#!/usr/bin/env python3

from mininet.net import Mininet
from mininet.node import RemoteController
from mininet.cli import CLI
from mininet.link import TCLink
from mininet.log import setLogLevel

def setup_network():
    setLogLevel('info')

    # Create the network
    net = Mininet(controller=RemoteController, link=TCLink)

    # Add remote controller
    c0 = net.addController('c0', controller=RemoteController, ip='127.0.0.1', port=6653)

    # Add switch and hosts
    s1 = net.addSwitch('s1')
    h1 = net.addHost('h1', ip='10.0.0.1/24')
    h2 = net.addHost('h2', ip='10.0.0.2/24')

    # Add links
    net.addLink(h1, s1)
    net.addLink(h2, s1)

    # Start network
    net.start()

    print("\n=== Installing static flows ===")
    # Check ports first
    # By default in Mininet: h1->port1, h2->port2, local switch->LOCAL
    s1.cmd('ovs-ofctl add-flow s1 "priority=100,ip,nw_src=10.0.0.1,nw_dst=10.0.0.2,actions=output:2"')
    s1.cmd('ovs-ofctl add-flow s1 "priority=100,ip,nw_src=10.0.0.2,nw_dst=10.0.0.1,actions=output:1"')

    print("\n=== Starting iperf test ===")
    # Start iperf server on h1
    h1.cmd('iperf -s -i 1 &')
    # Run iperf client on h2 for 60 seconds
    print(h2.cmd('iperf -c 10.0.0.1 -t 60'))

    print("\n=== Network ready. Dashboard should now see traffic ===")
    CLI(net)  # Optional: interactive CLI

    # Stop network on exit
    net.stop()

if __name__ == '__main__':
    setup_network()