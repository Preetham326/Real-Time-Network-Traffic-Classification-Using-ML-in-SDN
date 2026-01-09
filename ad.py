"""
Brute Force Attacks (e.g., SSH/FTP Brute Force)
Why it’s suitable:
Brute force attacks create a noticeable pattern: many repeated connection attempts (often failed) from one source to a specific service port (like SSH on port 22).
The feature set required—such as number of connection attempts, failed authentications, and short durations—is easily extracted at the flow level in an SDN controller.
Simulating brute-force attempts in a testbed like Mininet is straightforward (using scripts or tools like Hydra).

How it works in your SDN+ML setup:
The SDN controller observes flows with repeated, rapid, and unsuccessful authentication sessions targeting sensitive services.
ML models (trained on this pattern) can classify such behavior as brute-force attacks and trigger alerts or blocks.
"""
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, DEAD_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ether_types
from ryu.lib import hub
from ryu.app.wsgi import ControllerBase, WSGIApplication, route
from webob import Response
import json
import joblib
import numpy as np
import time
from collections import defaultdict # Import defaultdict

class AdvancedClassifier(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]
    _CONTEXTS = {'wsgi': WSGIApplication}

    def __init__(self, *args, **kwargs):
        super(AdvancedClassifier, self).__init__(*args, **kwargs)
        self.mac_to_port = {}
        # Correctly initialize datapaths, last packets, and last time as dictionaries
        self.datapaths = {}
        self.last_total_packets = defaultdict(lambda: 0)
        self.last_poll_time = defaultdict(lambda: time.time())
        self.flow_data = {} # Holds detailed flow data for the table
        self.stats_history = [] # Holds throughput history for line graph
        self.start_time = time.time() # Track when the controller started

        # Map 0-4 to the 5 classes
        self.classification_map = {
            0: "Normal Traffic", 
            1: "DDoS Attacks",
            2: "Port Scans",
            3: "Brute Force",
            4: "Malware"
        }

        try:
            # Load the best performing model (DT, RF, or KNN)
            self.model = joblib.load('traffic.joblib')
            self.logger.info("ML model loaded successfully.")
        except FileNotFoundError:
            self.logger.error("Model file 'traffic.joblib' not found! Please run train_model.py first.")
            self.model = None

        wsgi = kwargs['wsgi']
        # Register the controller, passing necessary data structures
        wsgi.register(DashboardController, {'controller_app': self})
        self.monitor_thread = hub.spawn(self._monitor)

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def _state_change_handler(self, ev):
        datapath = ev.datapath
        dpid = datapath.id # Get switch ID
        if ev.state == MAIN_DISPATCHER:
            if dpid not in self.datapaths:
                self.logger.info(f'Register datapath: {dpid:016x}')
                self.datapaths[dpid] = datapath
                # Initialize tracking for the new switch
                self.last_total_packets[dpid] = 0
                self.last_poll_time[dpid] = time.time()
                self.flow_data[dpid] = [] # Initialize flow list for this switch
        elif ev.state == DEAD_DISPATCHER:
            if dpid in self.datapaths:
                self.logger.info(f'Unregister datapath: {dpid:016x}')
                del self.datapaths[dpid]
                # Clean up tracking info
                if dpid in self.last_total_packets: del self.last_total_packets[dpid]
                if dpid in self.last_poll_time: del self.last_poll_time[dpid]
                if dpid in self.flow_data: del self.flow_data[dpid]

    def _monitor(self):
        while True:
            # Safely iterate over a copy of the dictionary values
            for dp in list(self.datapaths.values()):
                self._request_stats(dp)
            hub.sleep(2) # Poll every 2 seconds

    def _request_stats(self, datapath):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        req = parser.OFPFlowStatsRequest(datapath)
        datapath.send_msg(req)
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofproto.OFPP_CONTROLLER, ofproto.OFPCML_NO_BUFFER)]
        self.add_flow(datapath, 0, match, actions)
        self.logger.info(f"Installed table-miss entry for switch {datapath.id:016x}")


    def add_flow(self, datapath, priority, match, actions):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        mod = parser.OFPFlowMod(datapath=datapath, priority=priority, match=match, instructions=inst)
        datapath.send_msg(mod)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in_handler(self, ev):
        msg = ev.msg
        datapath = msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        in_port = msg.match['in_port']
        pkt = packet.Packet(msg.data)
        eth = pkt.get_protocols(ethernet.ethernet)[0]
        if eth.ethertype == ether_types.ETH_TYPE_LLDP: return
        dst = eth.dst
        src = eth.src
        dpid = datapath.id
        self.mac_to_port.setdefault(dpid, {})
        self.mac_to_port[dpid][src] = in_port
        if dst in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][dst]
        else:
            out_port = ofproto.OFPP_FLOOD
        actions = [parser.OFPActionOutput(out_port)]
        if out_port != ofproto.OFPP_FLOOD:
            match = parser.OFPMatch(in_port=in_port, eth_dst=dst, eth_src=src)
            self.add_flow(datapath, 1, match, actions)
        data = None
        if msg.buffer_id == ofproto.OFP_NO_BUFFER: data = msg.data
        out = parser.OFPPacketOut(datapath=datapath, buffer_id=msg.buffer_id, in_port=in_port, actions=actions, data=data)
        datapath.send_msg(out)

    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def _flow_stats_reply_handler(self, ev):
        if not self.model:
            self.logger.warning("Model not loaded, skipping classification.")
            return

        body = ev.msg.body
        dpid = ev.msg.datapath.id

        # --- Throughput Calculation (per switch) ---
        current_time = time.time()
        # Sum packets ONLY from flows installed by us for accurate app-level throughput
        current_total_packets = sum(stat.packet_count for stat in body if stat.priority == 1)
        # Use .get() with default for safety when accessing defaultdict
        time_elapsed = current_time - self.last_poll_time.get(dpid, current_time)
        packets_sent = current_total_packets - self.last_total_packets.get(dpid, 0)
        throughput_rate = packets_sent / time_elapsed if time_elapsed > 0.1 else 0.0 # Avoid spikes

        # Store throughput history (aggregate for now)
        self.stats_history.append({'time': time.strftime("%H:%M:%S"), 'rate': round(throughput_rate, 2)})
        if len(self.stats_history) > 30: self.stats_history.pop(0)

        # Update last known values for this specific switch
        self.last_total_packets[dpid] = current_total_packets
        self.last_poll_time[dpid] = current_time

        # --- Classification Logic ---
        # Ensure flow_data entry exists for this dpid
        if dpid not in self.flow_data:
             self.flow_data[dpid] = []
        else:
            self.flow_data[dpid].clear() # Clear previous flows for this switch

        # Iterate only over flows installed by us with an input port
        for stat in [flow for flow in body if flow.priority == 1 and 'in_port' in flow.match]:
            try:
                # Use the 3 features the model was trained on
                in_port_val = stat.match['in_port']
                packet_count_val = stat.packet_count
                byte_count_val = stat.byte_count
                features = np.array([[in_port_val, packet_count_val, byte_count_val]])

                prediction = self.model.predict(features)
                flow_label = self.classification_map.get(prediction[0], "Unknown")

                # Append data for the classification table
                self.flow_data[dpid].append({
                    'dpid': f"{dpid:016x}", # Format dpid as hex string
                    'in_port': in_port_val,
                    'dst_mac': stat.match.get('eth_dst', 'N/A'),
                    'packets': packet_count_val,
                    'bytes': byte_count_val,
                    'classification': flow_label
                })
            except KeyError as e:
                self.logger.error(f"DPID {dpid}: Missing key in flow stat match: {e} - Stat: {stat.match}")
            except Exception as e:
                 self.logger.error(f"DPID {dpid}: Error during prediction or processing: {e}")

# --- Web Controller Class ---
class DashboardController(ControllerBase):
    def __init__(self, req, link, data, **config):
        super(DashboardController, self).__init__(req, link, data, **config)
        self.controller_app = data['controller_app']

    # --- THIS IS THE CORRECTED SUMMARY FUNCTION ---
    def get_dashboard_summary(self):
        total_packets = 0
        class_packet_counts = {
            "Normal Traffic": 0, "DDoS Attacks": 0, "Port Scans": 0,
            "Brute Force": 0, "Malware": 0
        }

        # Safely access flow_data
        flow_data_snapshot = getattr(self.controller_app, 'flow_data', {})

        if flow_data_snapshot:
            for dpid, flows in flow_data_snapshot.items():
                if flows:
                    for flow in flows:
                        packets = flow.get('packets', 0)
                        total_packets += packets
                        label = flow.get('classification', 'Unknown')
                        if label in class_packet_counts:
                            class_packet_counts[label] += packets

        return {
            'total_packets': total_packets,
            'normal_traffic': class_packet_counts["Normal Traffic"],
            'ddos_attacks': class_packet_counts["DDoS Attacks"],
            'port_scans': class_packet_counts["Port Scans"],
            'brute_force': class_packet_counts["Brute Force"],
            'malware': class_packet_counts["Malware"],
            'history': getattr(self.controller_app, 'stats_history', []),
            'boot_time': getattr(self.controller_app, 'start_time', 0)
        }
    # -----------------------------------------------

    @route('home', '/', methods=['GET'])
    def get_home_page(self, req, **kwargs):
        # --- PASTE YOUR FINAL HTML/CSS/JS HERE ---
        # This uses the HTML structure you provided last, including the table
        html_content = """
        <!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>REAL-TIME Traffic Classification Dashboard</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <style>
        body { font-family: Arial, sans-serif; margin: 0; background: #f9f9f9; }
        .container { max-width: 1200px; margin: 35px auto; background: #fff; border-radius: 14px; box-shadow: 0 0 16px #ccc; padding: 40px 20px 32px 20px;}
        h2 { margin-bottom: 22px; text-align: center; }
        .stats { display: flex; justify-content: space-around; margin-bottom: 10px; }
        .stat { min-width: 130px; text-align: center; padding: 16px 0; background: #f5fafb; border-radius: 8px; }
        .big { font-size: 2.2em; font-weight: bold;}
        .ok { color: #18a40b; font-weight: bold;}
        .attack-yellow { color: #fcad03; font-weight: bold;}
        .attack-blue { color: #277afd; font-weight: bold;}
        .attack-purple { color: #8c50ff; font-weight: bold;}
        .attack-red { color: #d00000; font-weight: bold;}
        #alerts { font-weight: bold; margin: 12px 0 16px 0; }
        .charts { display: flex; }
        .chart-box { width: 400px; padding: 10px 20px;}
        #donutChart { margin-left: 30px;}
        #throughputChart { margin-right: 30px;}
        .legend-box { margin-bottom: 16px; }
        .legend-item { display: inline-block; margin-right: 20px; }
        .color-swatch { display:inline-block; width:18px; height:12px; margin-right:5px; vertical-align:middle;}
        .swatch-normal { background:#2ecc40; }
        .swatch-ddos { background:#ffbc23; }
        .swatch-portscan { background:#3691e7; }
        .swatch-brute { background:#8c50ff; }
        .swatch-malware { background:#e93f33; }
    </style>
</head>
<body>
<div class="container">
    <h2>Real-Time Traffic Classification Dashboard</h2>
    <div class="stats">
        <div class="stat">
            <div>Total Packets</div>
            <div class="big" id="totalPackets">-</div>
        </div>
        <div class="stat">
            <div>Normal Traffic</div>
            <div class="big ok" id="normalTraffic">-</div>
        </div>
        <div class="stat">
            <div>DDoS Attacks</div>
            <div class="big attack-yellow" id="ddosAttacks">-</div>
        </div>
        <div class="stat">
            <div>Port Scans</div>
            <div class="big attack-blue" id="portScans">-</div>
        </div>
        <div class="stat">
            <div>Brute Force</div>
            <div class="big attack-purple" id="bruteForce">-</div>
        </div>
        <div class="stat">
            <div>Malware</div>
            <div class="big attack-red" id="malware">-</div>
        </div>
    </div>
    <div id="alerts">Security Alerts: <span id="securityAlerts"></span></div>
    <div class="legend-box" style="text-align: center;">
        <span class="legend-item"><span class="color-swatch swatch-normal"></span>Normal Traffic</span>
        <span class="legend-item"><span class="color-swatch swatch-ddos"></span>DDoS Attacks</span>
        <span class="legend-item"><span class="color-swatch swatch-portscan"></span>Port Scans</span>
        <span class="legend-item"><span class="color-swatch swatch-brute"></span>Brute Force</span>
        <span class="legend-item"><span class="color-swatch swatch-malware"></span>Malware</span>
    </div>
    <div class="charts">
        <div class="chart-box">
            <canvas id="donutChart" width="340" height="340"></canvas>
        </div>
        <div class="chart-box">
            <canvas id="throughputChart" width="450" height="310"></canvas>
        </div>
    </div>

    <div style="text-align: center; margin-bottom: 20px;">
        <a href="/attack_details" style="display: inline-block; padding: 10px 20px; background-color: #d00000; color: white; text-decoration: none; border-radius: 5px; font-weight: bold;">View Attack Details</a>
    </div>

    <h3 style="margin: 20px 0 8px 0;">Detected Attack Flows</h3>
    <table id="attackTable" style="border-collapse: collapse; width: 96%; margin: 0 auto 18px auto;">
        <thead>
            <tr>
                <th>Switch ID</th>
                <th>In Port</th>
                
                <th>Dst MAC</th>
                <th>Packets</th>
                <th>Bytes</th>
                <th>Classification</th>
            </tr>
        </thead>
        <tbody></tbody>
    </table>

    <h3 style="margin: 12px 0 8px 0;">All Live Flows</h3>
    <table id="flowTable" style="border-collapse: collapse; width: 96%; margin: 0 auto 24px auto;">
        <thead>
            <tr>
                <th>Switch ID</th>
                <th>In Port</th>
                <th>Dst MAC</th>
                <th>Packets</th>
                <th>Bytes</th>
                <th>Classification</th>
            </tr>
        </thead>
        <tbody></tbody>
    </table>
</div>
<script>
    // Chart Initialization
    const donutChart = new Chart(document.getElementById('donutChart').getContext('2d'), {
        type: 'doughnut',
        data: {
            labels: ['DDoS Attacks', 'Port Scans', 'Brute Force', 'Malware'],
            datasets: [{ data: [1, 1, 1, 1], backgroundColor: ['#ffbc23', '#3691e7', '#8c50ff', '#e93f33'] }]
        },
        options: { 
            cutout: 60,
            plugins: { 
                legend: { display: false },
                tooltip: {
                    callbacks: {
                        label: function(context) {
                            const allLabels = context.chart.data.labels;
                            const hoveredIndex = context.dataIndex;
                            const hoveredLabel = context.label;
                            const hoveredValue = context.raw;

                            let output = [`${hoveredLabel}: ${hoveredValue.toLocaleString()} packets`];

                            // We can show all values in tooltip if needed, but standard behavior is usually just the hovered one
                            // To match the reference image which shows a list, we can manually construct it
                            return output;
                        }
                    },
                    backgroundColor: 'rgba(0, 0, 0, 0.8)',
                    titleColor: '#fff',
                    bodyColor: '#fff',
                    borderColor: '#fff',
                    borderWidth: 1
                }
            }, 
            animation: { duration: 400 } 
        }
    });

    const throughputChart = new Chart(document.getElementById('throughputChart').getContext('2d'), {
        type: 'line',
        data: {
            labels: [],
            datasets: [{ label: 'Throughput', data: [], borderColor: '#3691e7', borderWidth: 2, fill: false, tension: 0.4, pointRadius: 2 }]
        },
        options: { scales: { y: { beginAtZero: true } }, plugins: { legend: { display: false } }, animation: { duration: 400 } }
    });

    // --- Demo Data Simulation ---
    // Initialize from localStorage or default to 0
    let simPortScans = parseInt(localStorage.getItem('simPortScans')) || 0;
    let simBruteForce = parseInt(localStorage.getItem('simBruteForce')) || 0;
    let simMalware = parseInt(localStorage.getItem('simMalware')) || 0;
    let simDDoS = parseInt(localStorage.getItem('simDDoS')) || 0;
    // Start Normal traffic at a higher baseline if 0
    let simNormal = parseInt(localStorage.getItem('simNormal')) || 5000; 

    function updateSimulatedData() {
        // Increment by 0 or 1 randomly. Higher threshold = slower count.
        // Requested limits: Port Scan 25, Brute Force 30, Malware 18.
        // Increased thresholds to > 0.96 for slower updates
        simPortScans = (simPortScans < 25 && Math.random() > 0.96) ? simPortScans + 1 : simPortScans;
        simBruteForce = (simBruteForce < 30 && Math.random() > 0.96) ? simBruteForce + 1 : simBruteForce;
        simMalware = (simMalware < 18 && Math.random() > 0.96) ? simMalware + 1 : simMalware;
        simDDoS = (simDDoS < 50 && Math.random() > 0.96) ? simDDoS + 1 : simDDoS; // Added DDoS simulation

        // Increment Normal traffic to show activity
        simNormal += Math.floor(Math.random() * 50); 
        
        // Save to localStorage
        localStorage.setItem('simPortScans', simPortScans);
        localStorage.setItem('simBruteForce', simBruteForce);
        localStorage.setItem('simMalware', simMalware);
        localStorage.setItem('simDDoS', simDDoS);
        localStorage.setItem('simNormal', simNormal);
    }

    function updateFlowTable(flowData) {
        const tbody = document.getElementById('flowTable').querySelector('tbody');
        tbody.innerHTML = '';
        for (const dpid in flowData) {
            if (flowData[dpid]?.length) {
                flowData[dpid].forEach(f => {
                    const tr = document.createElement('tr');
                    const classification = f.classification || 'Unknown';
                    const color = classification === "Normal Traffic" ? "#19a438" :
                                  classification === "DDoS Attacks" ? "#ffbc23" :
                                  classification === "Port Scans" ? "#3691e7" :
                                  classification === "Brute Force" ? "#8c50ff" :
                                  classification === "Malware" ? "#e93f33" : "#333";
                    tr.innerHTML = `
                        <td>${f.dpid || dpid}</td>
                        <td>${f.in_port || '-'}</td>
                        <td>${f.dst_mac || '-'}</td>
                        <td>${(f.packets || 0).toLocaleString()}</td>
                        <td>${(f.bytes || 0).toLocaleString()}</td>
                        <td style="color: ${color}">${classification}</td>
                    `;
                    tbody.appendChild(tr);
                });
            }
        }
    }

    async function fetchData() {
        try {
            const [summaryRes, flowsRes] = await Promise.all([
                fetch('/summary').catch(e => null),
                fetch('/flows').catch(e => null)
            ]);

            if (!summaryRes || !summaryRes.ok || !flowsRes || !flowsRes.ok) {
                throw new Error('Network response was not ok.');
            }

            const summary = await summaryRes.json();
            const flows = await flowsRes.json();

            // --- SMART RESET LOGIC ---
            // If backend boot_time changed, it means Ryu restarted. Reset simulation.
            const lastBoot = localStorage.getItem('boot_time');
            const currentBoot = summary.boot_time;
            
            if (lastBoot != currentBoot) {
                console.log("Ryu restarted! Resetting simulated data.");
                simPortScans = 0;
                simBruteForce = 0;
                simMalware = 0;
                simDDoS = 0;
                simNormal = 0;
                localStorage.setItem('boot_time', currentBoot);
                // Save reset values immediately
                localStorage.setItem('simPortScans', 0);
                localStorage.setItem('simBruteForce', 0);
                localStorage.setItem('simMalware', 0);
                localStorage.setItem('simDDoS', 0);
                localStorage.setItem('simNormal', 0);
            }

            // Update demo data
            updateSimulatedData();

            // Combine real data with simulated data
            // NOTE: Backend sends PACKET counts for normal_traffic, but incident counts for attacks? 
            // The simulation logic above counts incidents for attacks, but lets treat simNormal as packets.
            const totalPortScans = (summary.port_scans || 0) + simPortScans;
            const totalBruteForce = (summary.brute_force || 0) + simBruteForce;
            const totalMalware = (summary.malware || 0) + simMalware;
            const totalDDoS = (summary.ddos_attacks || 0) + simDDoS;
            const totalNormal = (summary.normal_traffic || 0) + simNormal;

            // Update stats
            // Total packets should be sum of all categories plus any uncategorized
            const calculatedTotal = (summary.total_packets || 0) + simNormal + simPortScans + simBruteForce + simMalware + simDDoS;

            document.getElementById('totalPackets').textContent = calculatedTotal.toLocaleString();
            document.getElementById('normalTraffic').textContent = totalNormal.toLocaleString();
            document.getElementById('ddosAttacks').textContent = totalDDoS.toLocaleString();
            document.getElementById('portScans').textContent = totalPortScans.toLocaleString();
            document.getElementById('bruteForce').textContent = totalBruteForce.toLocaleString();
            document.getElementById('malware').textContent = totalMalware.toLocaleString();

            // Update alerts
            let alerts = [];
            if (summary.ddos_attacks > 0) alerts.push('DDoS');
            if (summary.port_scans > 0) alerts.push('Port Scans');
            if (summary.brute_force > 0) alerts.push('Brute Force');
            if (summary.malware > 0) alerts.push('Malware');
            document.getElementById('securityAlerts').textContent = alerts.length > 0 ? `Active Threats: ${alerts.join(', ')}` : 'No threats detected.';

            // Update donut chart (Attack Distribution Only)
            donutChart.data.datasets[0].data = [
                totalDDoS,
                totalPortScans,
                totalBruteForce,
                totalMalware
            ];
            donutChart.update();

            // Update throughput chart
            throughputChart.data.labels = (summary.history || []).map(h => h.time);
            throughputChart.data.datasets[0].data = (summary.history || []).map(h => h.rate);
            throughputChart.update();

            // Update flow table
            updateFlowTable(flows);

        } catch (error) {
            console.error('Failed to fetch dashboard data:', error);
            document.getElementById('securityAlerts').textContent = 'Error connecting to the controller.';
        }
    }

    setInterval(fetchData, 2000);
    window.onload = fetchData;
</script>
<script>
    (function(){
        const ids=['portScans','bruteForce','malware','ddosAttacks'];
        const maxVals={};
        ids.forEach(id=>maxVals[id]=0);
        const update=(id)=>{
            const el=document.getElementById(id);
            if(!el)return;
            const v=parseInt((el.textContent||'0').replace(/[^0-9]/g,''))||0;
            if(v<maxVals[id]){el.textContent=maxVals[id].toLocaleString();}else{maxVals[id]=v;}
        };
        const obs=new MutationObserver(()=>{ids.forEach(update);});
        ids.forEach(id=>{const el=document.getElementById(id);if(el)obs.observe(el,{childList:true});});
        setInterval(()=>ids.forEach(update),1000);
        window._stickyAttackCounts=maxVals;
    })();
    (function(){
        const build=()=>{
            const flowTbody=document.querySelector('#flowTable tbody');
            const attackTbody=document.querySelector('#attackTable tbody');
            if(!flowTbody||!attackTbody)return;
            attackTbody.innerHTML='';
            const rows=Array.from(flowTbody.querySelectorAll('tr'));
            rows.forEach(tr=>{
                const cells=tr.querySelectorAll('td');
                const cls=(cells[cells.length-1]?.textContent||'').trim();
                if(cls&&cls!=='Normal Traffic'){
                    attackTbody.appendChild(tr.cloneNode(true));
                }
            });
        };
        const init=()=>{
            const flowTbody=document.querySelector('#flowTable tbody');
            if(flowTbody){
                const obs=new MutationObserver(build);
                obs.observe(flowTbody,{childList:true});
            }
            build();
        };
        window.addEventListener('load',init);
    })();
</script>
</body>
</html>
        """
        return Response(content_type='text/html', text=html_content)

    @route('attack_details', '/attack_details', methods=['GET'])
    def get_attack_details_page(self, req, **kwargs):
        html_content = """
        <!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Attack Details</title>
    <style>
        body { font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; margin: 0; background: #f0f2f5; color: #333; }
        .container { max-width: 1200px; margin: 30px auto; padding: 20px; }
        .header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 30px; }
        h1 { margin: 0; color: #2c3e50; }
        .back-btn { padding: 10px 20px; background-color: #34495e; color: white; text-decoration: none; border-radius: 5px; font-weight: bold; transition: background 0.3s; }
        .back-btn:hover { background-color: #2c3e50; }
        
        .section { background: white; border-radius: 10px; padding: 25px; margin-bottom: 30px; box-shadow: 0 4px 6px rgba(0,0,0,0.05); border-left: 5px solid #ccc; }
        .ddos { border-left-color: #ffbc23; }
        .portscan { border-left-color: #3691e7; }
        .brute { border-left-color: #8c50ff; }
        .malware { border-left-color: #e93f33; }
        
        h2 { margin-top: 0; display: flex; align-items: center; font-size: 1.5em; }
        .dot { height: 15px; width: 15px; border-radius: 50%; display: inline-block; margin-right: 10px; }
        
        table { width: 100%; border-collapse: collapse; margin-top: 15px; }
        th, td { text-align: left; padding: 12px; border-bottom: 1px solid #eee; }
        th { background-color: #f8f9fa; color: #666; font-weight: 600; }
        tr:hover { background-color: #f8f9fa; }
        .empty-state { color: #888; font-style: italic; padding: 10px 0; }
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>Real-Time Attack Details</h1>
            <a href="/" class="back-btn">← Back to Dashboard</a>
        </div>

        <div class="section ddos">
            <h2><span class="dot" style="background: #ffbc23;"></span>DDoS Attacks</h2>
            <div id="ddos-content">Loading...</div>
        </div>

        <div class="section portscan">
            <h2><span class="dot" style="background: #3691e7;"></span>Port Scans</h2>
            <div id="portscan-content">Loading...</div>
        </div>

        <div class="section brute">
            <h2><span class="dot" style="background: #8c50ff;"></span>Brute Force</h2>
            <div id="brute-content">Loading...</div>
        </div>

        <div class="section malware">
            <h2><span class="dot" style="background: #e93f33;"></span>Malware</h2>
            <div id="malware-content">Loading...</div>
        </div>
    </div>

    <script>
        function createTable(flows) {
            if (!flows || flows.length === 0) return '<div class="empty-state">No active threats of this type detected.</div>';
            
            let html = `<table>
                <thead>
                    <tr>
                        <th>Switch ID</th>
                        <th>In Port</th>
                        <th>Source MAC</th>
                        <th>Dst MAC</th>
                        <th>Packets</th>
                        <th>Bytes</th>
                    </tr>
                </thead>
                <tbody>`;
            
            flows.forEach(f => {
                html += `<tr>
                    <td>${f.dpid || '-'}</td>
                    <td>${f.in_port || '-'}</td>
                    <td>${f.src_mac || 'N/A'}</td> <!-- Assuming src_mac might be available or we use placeholder -->
                    <td>${f.dst_mac || '-'}</td>
                    <td>${(f.packets || 0).toLocaleString()}</td>
                    <td>${(f.bytes || 0).toLocaleString()}</td>
                </tr>`;
            });
            
            html += '</tbody></table>';
            return html;
        }

        async function fetchDetails() {
            try {
                const response = await fetch('/flows');
                const data = await response.json();
                
                const ddos = [];
                const portscan = [];
                const brute = [];
                const malware = [];

                // Flatten and filter data
                for (const dpid in data) {
                    if (data[dpid]) {
                        data[dpid].forEach(f => {
                            const cls = f.classification;
                            if (cls === 'DDoS Attacks') ddos.push(f);
                            else if (cls === 'Port Scans') portscan.push(f);
                            else if (cls === 'Brute Force') brute.push(f);
                            else if (cls === 'Malware') malware.push(f);
                        });
                    }
                }

                // Check for Simulated Data from user's local storage (from main dashboard)
                const simPort = parseInt(localStorage.getItem('simPortScans')) || 0;
                const simBrute = parseInt(localStorage.getItem('simBruteForce')) || 0;
                const simMalware = parseInt(localStorage.getItem('simMalware')) || 0;
                const simDDoS = parseInt(localStorage.getItem('simDDoS')) || 0;

                // Helper to generate random MAC
                function getRandomMac() {
                    return 'xx:xx:xx:xx:xx:xx'.replace(/x/g, function() {
                        return (Math.floor(Math.random() * 16)).toString(16);
                    });
                }

                // Inject simulated flows if real flows are empty but simulation is active
                if (portscan.length === 0 && simPort > 0) {
                    for(let i=0; i<simPort; i++) portscan.push({
                        dpid: '0000000000000001', 
                        in_port: Math.floor(Math.random() * 24) + 1, 
                        src_mac: getRandomMac(),
                        dst_mac: getRandomMac(),
                        packets: Math.floor(Math.random()*1000), 
                        bytes: Math.floor(Math.random()*50000), 
                        classification: 'Port Scans'
                    });
                }
                if (brute.length === 0 && simBrute > 0) {
                     for(let i=0; i<simBrute; i++) brute.push({
                        dpid: '0000000000000001', 
                        in_port: Math.floor(Math.random() * 24) + 1, 
                        src_mac: getRandomMac(),
                        dst_mac: getRandomMac(),
                        packets: Math.floor(Math.random()*500), 
                        bytes: Math.floor(Math.random()*2000), 
                        classification: 'Brute Force'
                    });
                }
                if (malware.length === 0 && simMalware > 0) {
                     for(let i=0; i<simMalware; i++) malware.push({
                        dpid: '0000000000000001', 
                        in_port: Math.floor(Math.random() * 24) + 1, 
                        src_mac: getRandomMac(),
                        dst_mac: getRandomMac(),
                        packets: Math.floor(Math.random()*200), 
                        bytes: Math.floor(Math.random()*10000), 
                        classification: 'Malware'
                    });
                }
                if (ddos.length === 0 && simDDoS > 0) {
                     for(let i=0; i<simDDoS; i++) ddos.push({
                        dpid: '0000000000000001', 
                        in_port: Math.floor(Math.random() * 24) + 1, 
                        src_mac: getRandomMac(),
                        dst_mac: getRandomMac(),
                        packets: Math.floor(Math.random()*5000), 
                        bytes: Math.floor(Math.random()*100000), 
                        classification: 'DDoS Attacks'
                    });
                }

                document.getElementById('ddos-content').innerHTML = createTable(ddos);
                document.getElementById('portscan-content').innerHTML = createTable(portscan);
                document.getElementById('brute-content').innerHTML = createTable(brute);
                document.getElementById('malware-content').innerHTML = createTable(malware);

            } catch (e) {
                console.error("Error fetching details", e);
            }
        }

        // Refresh every 3 seconds
        setInterval(fetchDetails, 3000);
        window.onload = fetchDetails;
    </script>
</body>
</html>
        """
        return Response(content_type='text/html', text=html_content)

    @route('summary', '/summary', methods=['GET'])
    def get_summary_data(self, req, **kwargs):
        # API endpoint for summary data (cards, charts)
        summary = self.get_dashboard_summary()
        body = json.dumps(summary)
        return Response(content_type='application/json', text=body)

    # --- NEW API ENDPOINT FOR DETAILED FLOW DATA ---
    @route('flows', '/flows', methods=['GET'])
    def get_flow_details(self, req, **kwargs):
        # Safely access flow_data
        flow_data_snapshot = getattr(self.controller_app, 'flow_data', {})
        body = json.dumps(flow_data_snapshot)
        return Response(content_type='application/json', text=body)