// Frames (IPv4 / ARP) injected into a node's SimpleNetDevice receive path: IPv4 L3 incl.
// fragment reassembly, ICMPv4, UDP, and TCP into a listening socket that accepts and sends data.
#include "stack.h"
using namespace ns3;
using namespace fuzzstack;

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    auto frames = SplitFrames(data, size, {0x0800, 0x0806});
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
    stack.Install(node);
    AddAddresses(node, dev, true);
    SetupSockets(node, false);
    RunFrames(node, dev, frames);
    return 0;
}
