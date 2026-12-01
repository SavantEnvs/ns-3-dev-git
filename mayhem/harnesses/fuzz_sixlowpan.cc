// 6LoWPAN frames into a SixLowPanNetDevice stacked on a SimpleNetDevice: IPHC/HC1/NHC
// decompression, FRAG1/FRAGN reassembly, mesh/BC0 dispatch, then the IPv6 stack above it.
#include "ns3/sixlowpan-module.h"
#include "stack.h"
using namespace ns3;
using namespace fuzzstack;

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    // 0xA0ED is SixLowPanNetDevice's own ethertype on non-802.15.4 links; 0x86DD is plain IPv6.
    auto frames = SplitFrames(data, size, {0xA0ED, 0x86DD});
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
    SixLowPanHelper six;
    NetDeviceContainer sd = six.Install(NetDeviceContainer(dev));
    AddAddresses(node, sd.Get(0), false);
    SetupSockets(node, true);
    RunFrames(node, dev, frames);
    return 0;
}
