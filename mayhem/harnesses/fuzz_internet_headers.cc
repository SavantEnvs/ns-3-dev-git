// Protocol header deserializers in isolation (network + internet modules), each Print'ed and (except radiotap)
// re-serialized. First byte picks the header class; the rest is the packet.
#include "ns3/internet-module.h"
#include "ns3/network-module.h"

#include <sstream>
#include <vector>
using namespace ns3;

template <typename H>
static void
Roundtrip(Ptr<Packet> p)
{
    H h;
    p->RemoveHeader(h);
    std::ostringstream os;
    static_cast<Header&>(h).Print(os);
    Ptr<Packet> q = Create<Packet>();
    q->AddHeader(h);
}

// Parse + Print only. For headers whose GetSerializedSize() echoes an attacker-supplied length
// field (RadiotapHeader returns the parsed it_len, while Serialize() writes every present field),
// re-serializing a parsed header is a call sequence ns-3 never makes: it only serializes headers
// it built itself with the setters, where the length is computed for it.
template <typename H>
static void
ParseOnly(Ptr<Packet> p)
{
    H h;
    p->RemoveHeader(h);
    std::ostringstream os;
    static_cast<Header&>(h).Print(os);
}

// Address kinds register lazily on first use; a running stack has registered the MAC address
// families before ArpHeader::Deserialize ever looks them up by (kind, length), so do the same.
static const bool g_macKindsRegistered = [] {
    Mac8Address().ConvertTo();
    Mac16Address().ConvertTo();
    Mac48Address().ConvertTo();
    Mac64Address().ConvertTo();
    return true;
}();

// Upstream bug (left for the stack targets, which reach it too): an unknown TCP option kind whose
// length byte is outside 2..40 makes TcpOptionUnknown::Deserialize return 0 and keep m_size == 0,
// so TcpHeader::Deserialize's option loop subtracts 0 forever. Walk the options the same way and
// skip such headers so this target keeps iterating instead of hanging on every such mutation.
static bool
TcpOptionsWouldHang(const uint8_t* h)
{
    unsigned off = h[12] >> 4;
    if (off < 5)
    {
        return false;
    }
    unsigned optLen = (off - 5) * 4;
    size_t pos = 20;
    while (optLen)
    {
        unsigned sz;
        switch (h[pos])
        {
        case 0: return false;                          // END
        case 1: sz = 1; break;                         // NOP
        case 2: sz = 4; break;                         // MSS
        case 3: sz = 3; break;                         // WINSCALE
        case 4: sz = 2; break;                         // SACK permitted
        case 8: sz = 10; break;                        // timestamp
        case 5: sz = h[pos + 1]; if (sz < 2) { return false; } break; // SACK
        default:
            sz = h[pos + 1];
            if (sz < 2 || sz > 40)
            {
                return true;
            }
        }
        if (sz > optLen)
        {
            return false;
        }
        optLen -= sz;
        pos += sz;
    }
    return false;
}

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 1)
    {
        return -1;
    }
    // Header::Deserialize trusts the caller to hand it a buffer as long as the header's own
    // length fields claim (ns-3 checks that only with NS_ASSERT), so a short input would read past
    // the end of the heap buffer on nearly every exec. Zero-pad past the largest length any single
    // header here can declare (u16 radiotap it_len, (len+1)*8 IPv6 extension headers, u8 ARP
    // address lengths); zero also terminates TCP option lists and radiotap present-word chains.
    static std::vector<uint8_t> buf;
    constexpr size_t kPad = 128 * 1024;
    buf.assign(data + 1, data + size);
    buf.resize(size - 1 + kPad, 0);
    Ptr<Packet> p = Create<Packet>(buf.data(), buf.size());
    switch (data[0] % 20)
    {
    case 0: Roundtrip<Ipv4Header>(p); break;
    case 1: Roundtrip<Ipv6Header>(p); break;
    case 2:
        if (!TcpOptionsWouldHang(buf.data()))
        {
            Roundtrip<TcpHeader>(p);
        }
        break;
    case 3: Roundtrip<UdpHeader>(p); break;
    case 4: Roundtrip<Icmpv4Header>(p); Roundtrip<Icmpv4Echo>(p); break;
    case 5: Roundtrip<Icmpv4DestinationUnreachable>(p); break;
    case 6: Roundtrip<Icmpv4TimeExceeded>(p); break;
    case 7: Roundtrip<ArpHeader>(p); break;
    case 8: Roundtrip<Ipv6ExtensionHopByHopHeader>(p); break;
    case 9: Roundtrip<Ipv6ExtensionDestinationHeader>(p); break;
    case 10: Roundtrip<Ipv6ExtensionRoutingHeader>(p); break;
    // Not Ipv6ExtensionLooseRoutingHeader: its Deserialize calls SetNumberAddress, which always
    // constructs Ipv6Address("") and NS_ABORTs, so every input of that class would abort.
    case 11: Roundtrip<Icmpv6NA>(p); break;
    case 12: Roundtrip<Ipv6ExtensionFragmentHeader>(p); break;
    case 13: Roundtrip<Icmpv6RA>(p); break;
    case 14: Roundtrip<Icmpv6NS>(p); break;
    case 15: Roundtrip<Icmpv6OptionPrefixInformation>(p); break;
    case 16: Roundtrip<EthernetHeader>(p); break;
    case 17: Roundtrip<LlcSnapHeader>(p); break;
    case 18: ParseOnly<RadiotapHeader>(p); break;
    case 19: Roundtrip<Ipv6ExtensionAHHeader>(p); break;
    }
    return 0;
}
