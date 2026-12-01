// ns-2 movement trace files (Ns2MobilityHelper): "$node_(i) set X_ ...", "$ns_ at t $node_(i)
// setdest x y v" lines, installed on a few nodes and played out by the simulator.
#include "common.h"

#include "ns3/core-module.h"
#include "ns3/mobility-module.h"
#include "ns3/network-module.h"
using namespace ns3;

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    std::string path = WriteTempFile(data, size);
    if (path.empty())
    {
        return 0;
    }
    {
        NodeContainer nodes;
        nodes.Create(4);
        Ns2MobilityHelper h(path);
        h.Install();
        Simulator::Stop(Seconds(100));
        Simulator::Run();
    }
    unlink(path.c_str());
    Simulator::Destroy();
    return 0;
}
