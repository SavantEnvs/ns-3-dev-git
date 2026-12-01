// UAN attribute text parsers: operator>> for UanModesList ("N|uid|uid|...", the UanPhy
// "SupportedModes" attribute string) and UanTxMode. Two modes are registered in the global mode
// factory once (read-only afterwards) so parsed uids can be resolved like the PHY does.
#include "ns3/uan-tx-mode.h"

#include <sstream>
#include <string>
using namespace ns3;

static uint32_t g_nModes = 0;

extern "C" int
LLVMFuzzerInitialize(int*, char***)
{
    UanTxModeFactory::CreateMode(UanTxMode::FSK, 80, 80, 12000, 2000, 2, "FSK");
    UanTxModeFactory::CreateMode(UanTxMode::PSK, 200, 200, 12000, 4000, 4, "QPSK");
    g_nModes = 2;
    return 0;
}

static void
Use(const UanTxMode& m, std::ostream& out)
{
    if (m.GetUid() < g_nModes)
    {
        out << m.GetName() << m.GetDataRateBps() << m.GetPhyRateSps() << m.GetCenterFreqHz()
            << m.GetBandwidthHz() << m.GetConstellationSize() << m.GetModType();
    }
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 1)
    {
        return -1;
    }
    std::istringstream is(std::string(reinterpret_cast<const char*>(data + 1), size - 1));
    std::ostringstream out;
    if (data[0] & 1)
    {
        UanTxMode m;
        is >> m;
        Use(m, out);
    }
    else
    {
        UanModesList ml;
        is >> ml;
        for (uint32_t i = 0; i < ml.GetNModes(); i++)
        {
            Use(ml[i], out);
        }
    }
    return 0;
}
