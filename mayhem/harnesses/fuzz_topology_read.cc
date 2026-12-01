// Topology file readers (topology-read module): Inet, Orbis and Rocketfuel formats, read from a
// file exactly as TopologyReaderHelper does. First byte picks the reader.
#include "common.h"

#include "ns3/core-module.h"
#include "ns3/inet-topology-reader.h"
#include "ns3/network-module.h"
#include "ns3/orbis-topology-reader.h"
#include "ns3/rocketfuel-topology-reader.h"
using namespace ns3;

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 1)
    {
        return -1;
    }
    std::string path = WriteTempFile(data + 1, size - 1);
    if (path.empty())
    {
        return 0;
    }
    Ptr<TopologyReader> r;
    switch (data[0] % 3)
    {
    case 0:
        r = CreateObject<InetTopologyReader>();
        break;
    case 1:
        r = CreateObject<OrbisTopologyReader>();
        break;
    default:
        r = CreateObject<RocketfuelTopologyReader>();
        break;
    }
    // Readers register node names in the process-global Names table; start each input empty.
    Names::Clear();
    r->SetFileName(path);
    NodeContainer nodes = r->Read();
    size_t n = nodes.GetN();
    for (auto it = r->LinksBegin(); it != r->LinksEnd(); ++it)
    {
        n += it->GetFromNode()->GetId() + it->GetToNode()->GetId();
        std::string v;
        it->GetAttributeFailSafe("Weight", v);
    }
    (void)n;
    unlink(path.c_str());
    r = nullptr;
    nodes = NodeContainer();
    Names::Clear();
    Simulator::Destroy();
    return 0;
}
