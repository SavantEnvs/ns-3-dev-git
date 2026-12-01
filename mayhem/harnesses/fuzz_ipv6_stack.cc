// IPv6 frames injected into a node's SimpleNetDevice receive path: Ipv6L3Protocol, extension
// headers/options, fragment reassembly, ICMPv6 (ND, RA, echo, errors), UDP and TCP over IPv6.
#include "stack.h"
using namespace ns3;
using namespace fuzzstack;

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    auto frames = SplitFrames(data, size, {0x86DD});
    if (frames.empty())
    {
        return -1;
    }
    Ptr<Node> node = CreateObject<Node>();
    Ptr<SimpleNetDevice> dev = CreateObject<SimpleNetDevice>();
    dev->SetAddress(Mac48Address("00:00:00:00:00:01"));
    dev->SetChannel(CreateObject<SimpleChannel>());
    node->AddDevice(dev);
    InternetStackHelper stack;
    stack.SetIpv4StackInstall(false);
    stack.Install(node);
    AddAddresses(node, dev, false);
    SetupSockets(node, true);
    RunFrames(node, dev, frames);
    return 0;
}
