from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, DEAD_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, ether_types
from ryu.lib import hub
from webob import Response

# --- NEW WEB IMPORTS ---
from ryu.app.wsgi import ControllerBase, WSGIApplication, route
import json
import joblib
import numpy as np

class RealTimeClassifier(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]
    # Link the web controller
    _CONTEXTS = {'wsgi': WSGIApplication}

    def __init__(self, *args, **kwargs):
        super(RealTimeClassifier, self).__init__(*args, **kwargs)
        self.mac_to_port = {}
        self.datapaths = {}
        
        # --- WEB PART: Store results for the API ---
        self.flow_data = {} 
        wsgi = kwargs['wsgi']
        wsgi.register(WebInterfaceController, {'flow_data': self.flow_data})

        try:
            self.model = joblib.load('traffic_classifier.joblib')
            self.logger.info("Machine Learning model loaded successfully.")
        except FileNotFoundError:
            self.logger.error("Model file 'traffic_classifier.joblib' not found!")
            self.model = None

        self.monitor_thread = hub.spawn(self._monitor)

    # ... (the _state_change_handler, _monitor, _request_stats, switch_features_handler, add_flow, and _packet_in_handler methods are all the same as the previous script)

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def _state_change_handler(self, ev):
        datapath = ev.datapath
        if ev.state == MAIN_DISPATCHER:
            if datapath.id not in self.datapaths:
                self.datapaths[datapath.id] = datapath
        elif ev.state == DEAD_DISPATCHER:
            if datapath.id in self.datapaths:
                del self.datapaths[datapath.id]

    def _monitor(self):
        while True:
            for dp in self.datapaths.values():
                self._request_stats(dp)
            hub.sleep(5) # Poll more frequently for web UI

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
        if not self.model: return
        body = ev.msg.body
        
        # Clear old data for this switch
        self.flow_data[ev.msg.datapath.id] = []
        
        for stat in [flow for flow in body if flow.priority == 1 and flow.match.get('in_port')]:
            in_port = stat.match['in_port']
            packets = stat.packet_count
            bytes_val = stat.byte_count
            
            features = np.array([[in_port, packets, bytes_val]])
            prediction = self.model.predict(features)
            flow_type = 'Bursty Traffic' if prediction[0] == 1 else 'Bulk Traffic'
            
            # --- WEB PART: Store results in dictionary instead of printing ---
            self.flow_data[ev.msg.datapath.id].append({
                'in_port': in_port,
                'eth_dst': stat.match['eth_dst'],
                'packets': packets,
                'bytes': bytes_val,
                'classification': flow_type
            })

# --- NEW WEB CONTROLLER CLASS ---
class WebInterfaceController(ControllerBase):
    def __init__(self, req, link, data, **config):
        super(WebInterfaceController, self).__init__(req, link, data, **config)
        self.flow_data = data['flow_data']

    @route('home', '/', methods=['GET'])
    def get_home_page(self, req, **kwargs):
        # This returns the HTML for the webpage
        html_content = """
        <!DOCTYPE html>
        <html>
        <head>
            <title>SDN Traffic Classifier</title>
            <style>
                body { font-family: sans-serif; margin: 2em; background-color: #f4f4f9; }
                h1 { color: #333; }
                #results { margin-top: 20px; }
                table { border-collapse: collapse; width: 100%; box-shadow: 0 2px 3px #ccc; }
                th, td { border: 1px solid #ddd; padding: 8px; text-align: left; }
                th { background-color: #4CAF50; color: white; }
                tr:nth-child(even) { background-color: #f2f2f2; }
            </style>
        </head>
        <body>
            <h1>Real-Time SDN Traffic Classification</h1>
            <div id="results">Loading live traffic data...</div>

            <script>
                function fetch_data() {
                    fetch('/data')
                        .then(response => response.json())
                        .then(data => {
                            let table = '<table><tr><th>Switch ID</th><th>In Port</th><th>Destination MAC</th><th>Packets</th><th>Bytes</th><th>Classification</th></tr>';
                            for (const dpid in data) {
                                data[dpid].forEach(flow => {
                                    table += `<tr><td>${dpid}</td><td>${flow.in_port}</td><td>${flow.eth_dst}</td><td>${flow.packets}</td><td>${flow.bytes}</td><td>${flow.classification}</td></tr>`;
                                });
                            }
                            table += '</table>';
                            document.getElementById('results').innerHTML = table;
                        });
                }
                setInterval(fetch_data, 5000); // Refresh every 5 seconds
            </script>
        </body>
        </html>
        """
        return Response(content_type='text/html', text=html_content)

    @route('data', '/data', methods=['GET'])
    def get_flow_data(self, req, **kwargs):
        # This is the API that returns the data as JSON
        body = json.dumps(self.flow_data)
        return Response(content_type='application/json', text=body)