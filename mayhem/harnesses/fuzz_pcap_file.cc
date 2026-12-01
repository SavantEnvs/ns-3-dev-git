// libpcap capture files read with ns-3's PcapFile (header parse, byte swapping, record reads).
#include "common.h"

#include "ns3/pcap-file.h"

#include <vector>
using namespace ns3;

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    std::string path = WriteTempFile(data, size, ".pcap");
    if (path.empty())
    {
        return 0;
    }
    {
        PcapFile f;
        f.Open(path, std::ios::in);
        if (!f.Fail())
        {
            std::vector<uint8_t> buf(65536);
            uint32_t sum = f.GetSnapLen() + f.GetDataLinkType() + f.GetSigFigs() + f.GetTimeZoneOffset();
            for (int i = 0; i < 10000; i++)
            {
                uint32_t sec, usec, incl, orig, readLen;
                f.Read(buf.data(), buf.size(), sec, usec, incl, orig, readLen);
                if (f.Fail() || f.Eof())
                {
                    break;
                }
                sum += sec + usec + incl + orig + readLen;
            }
            (void)sum;
        }
        f.Close();
    }
    unlink(path.c_str());
    return 0;
}
