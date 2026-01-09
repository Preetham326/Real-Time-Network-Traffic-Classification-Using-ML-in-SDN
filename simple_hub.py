# Import the necessary Ryu libraries
from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER
from ryu.controller.handler import set_ev_cls
from ryu.ofproto import ofproto_v1_3

class SimpleHub(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(SimpleHub, self).__init__(*args, **kwargs)

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        datapath = ev.msg.datapath
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser

        # This is the "match-all" rule. It matches any packet.
        match = parser.OFPMatch()

        # This action sends the packet to the controller's FLOOD port,
        # which means "send out on all ports except the one it came in on".
        actions = [parser.OFPActionOutput(ofproto.OFPP_FLOOD)]

        # Install the flow rule on the switch.
        # This tells the switch: "If you get a packet that matches anything (priority=0),
        # apply the FLOOD action to it."
        self.add_flow(datapath, 0, match, actions)
        self.logger.info("Installed table-miss flow entry on switch %s", datapath.id)

    def add_flow(self, datapath, priority, match, actions):
        ofproto = datapath.ofproto
        parser = datapath.ofproto_parser
        inst = [parser.OFPInstructionActions(ofproto.OFPIT_APPLY_ACTIONS, actions)]
        mod = parser.OFPFlowMod(datapath=datapath, priority=priority,
                                match=match, instructions=inst)
        datapath.send_msg(mod)