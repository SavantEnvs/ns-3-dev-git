// One node with a SimpleNetDevice and the full ns-3 internet stack (IPv4+IPv6, ARP, ICMP, UDP,
// TCP). The fuzz input is a sequence of frames delivered to the device's receive path, so the
// bytes travel exactly the way a frame from the wire does (Node::ReceiveFromDevice ->
// Ipv4L3Protocol/Ipv6L3Protocol/ArpL3Protocol::Receive -> L4 demux -> sockets).
// Everything is created per input and torn down with Simulator::Destroy().
#pragma once
#include "ns3/core-module.h"
#include "ns3/internet-module.h"
#include "ns3/network-module.h"

#include <vector>

namespace fuzzstack
{
using namespace ns3;

static void
SinkRecv(Ptr<Socket> s)
{
    Address from;
    while (Ptr<Packet> p = s->RecvFrom(from))
    {
        if (p->GetSize() == 0)
        {
            break;
        }
    }
}

static void
Accepted(Ptr<Socket> s, const Address&)
{
    s->SetRecvCallback(MakeCallback(&SinkRecv));
    // Queue data so the peer's advertised window (and zero-window probing / persist timer) matter.
    s->Send(Create<Packet>(6000));
}

static bool
AcceptAll(Ptr<Socket>, const Address&)
{
    return true;
}

struct Frame
{
    uint16_t proto;
    std::vector<uint8_t> bytes;
};

// Input format: repeated [selector:1][len:2 big-endian][len bytes]; the last frame takes the
// remaining bytes if shorter. selector picks the ethertype from `protos`.
static std::vector<Frame>
SplitFrames(const uint8_t* d, size_t n, const std::vector<uint16_t>& protos)
{
    std::vector<Frame> out;
    size_t i = 0;
    while (i < n && out.size() < 64)
    {
        uint16_t proto = protos[d[i] % protos.size()];
        i++;
        size_t len = n - i;
        if (n - i >= 2)
        {
            len = ((size_t)d[i] << 8) | d[i + 1];
            i += 2;
            if (len > n - i)
            {
                len = n - i;
            }
        }
        std::vector<uint8_t> b(d + i, d + i + len);
        // Ethernet carries at least 46 payload bytes (short frames are zero-padded on the wire),
        // so model that link: pad to the minimum like a NIC/CsmaNetDevice peer would deliver it.
        if (b.size() < 46)
        {
            b.resize(46, 0);
        }
        out.push_back({proto, std::move(b)});
        i += len;
    }
    return out;
}

static void
Deliver(Ptr<NetDevice> dev, Ptr<Packet> p, uint16_t proto, Mac48Address to, Mac48Address from)
{
    Ptr<SimpleNetDevice> sd = DynamicCast<SimpleNetDevice>(dev);
    sd->Receive(p, proto, to, from);
}

// Builds the node; `dev` is the device that receives frames, `l3dev` the one the IP stack runs on
// (the same, unless a SixLowPanNetDevice sits in between).
static void
SetupSockets(Ptr<Node> node, bool v6)
{
    Address any4 = InetSocketAddress(Ipv4Address::GetAny(), 9);
    Address any6 = Inet6SocketAddress(Ipv6Address::GetAny(), 9);
    Ptr<Socket> u = Socket::CreateSocket(node, UdpSocketFactory::GetTypeId());
    u->Bind(v6 ? any6 : any4);
    u->SetRecvCallback(MakeCallback(&SinkRecv));
    Ptr<Socket> t = Socket::CreateSocket(node, TcpSocketFactory::GetTypeId());
    t->Bind(v6 ? Address(Inet6SocketAddress(Ipv6Address::GetAny(), 80))
               : Address(InetSocketAddress(Ipv4Address::GetAny(), 80)));
    t->SetAcceptCallback(MakeCallback(&AcceptAll), MakeCallback(&Accepted));
    t->Listen();
}

static void
AddAddresses(Ptr<Node> node, Ptr<NetDevice> l3dev, bool v4)
{
    if (v4)
    {
        Ptr<Ipv4> ipv4 = node->GetObject<Ipv4>();
        int32_t i4 = ipv4->AddInterface(l3dev);
        ipv4->AddAddress(i4, Ipv4InterfaceAddress(Ipv4Address("10.0.0.1"), Ipv4Mask("255.255.255.0")));
        ipv4->SetUp(i4);
    }
    Ptr<Ipv6> ipv6 = node->GetObject<Ipv6>();
    int32_t i6 = ipv6->AddInterface(l3dev);
    ipv6->AddAddress(i6, Ipv6InterfaceAddress(Ipv6Address("2001:db8::1"), Ipv6Prefix(64)));
    ipv6->SetUp(i6);
}

static void
RunFrames(Ptr<Node> node, Ptr<NetDevice> dev, const std::vector<Frame>& frames)
{
    Mac48Address to = Mac48Address::ConvertFrom(dev->GetAddress());
    Mac48Address from("00:00:00:00:00:02");
    double t = 0.01;
    for (const auto& f : frames)
    {
        Ptr<Packet> p = Create<Packet>(f.bytes.data(), f.bytes.size());
        Simulator::ScheduleWithContext(node->GetId(), Seconds(t), &Deliver, dev, p, f.proto, to, from);
        t += 0.05;
    }
    Simulator::Stop(Seconds(t + 8));
    Simulator::Run();
    Simulator::Destroy();
}
} // namespace fuzzstack
