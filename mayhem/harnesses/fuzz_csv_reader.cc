// CsvReader over a stream: row/quote/comment parsing and typed GetValue conversions.
#include "ns3/csv-reader.h"

#include <sstream>
#include <string>
using namespace ns3;

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 1)
    {
        return -1;
    }
    static const char delims[] = {',', ';', '\t', ' ', '|'};
    std::istringstream is(std::string(reinterpret_cast<const char*>(data + 1), size - 1));
    CsvReader r(is, delims[data[0] % sizeof(delims)]);
    while (r.FetchNextRow())
    {
        for (std::size_t c = 0; c < r.ColumnCount(); c++)
        {
            double d;
            long long i;
            uint8_t u8;
            unsigned int b;
            std::string s;
            r.GetValue(c, d);
            r.GetValue(c, i);
            r.GetValue(c, u8);
            r.GetValue(c, b);
            r.GetValue(c, s);
        }
        (void)r.RowNumber();
        (void)r.IsBlankRow();
    }
    return 0;
}
