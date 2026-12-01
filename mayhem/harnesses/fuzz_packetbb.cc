// RFC 5444 generalized packets (PbbPacket): packet/message headers, address blocks, TLV blocks.
#include "ns3/packet.h"
#include "ns3/packetbb.h"

#include <sstream>
#include <vector>
using namespace ns3;

extern "C" int
LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    // RFC 5444 section 5.1: a <packet> always starts with the one-octet <pkt-header> (version +
    // flags); a zero-length datagram carries no packet at all.
    if (size < 1)
    {
        return -1;
    }
    // Header::Deserialize trusts the caller to hand it a buffer as long as the length fields
    // claim (ns-3 checks that only with NS_ASSERT), so a short datagram would read past the end of
    // the heap buffer on nearly every input. Pad the input with 0x01: every length-driven read stays
    // in bounds (a u16 message size plus a u16 TLV block plus one TLV overshoot < 256 KiB), and a
    // message starting in the padding has msg-addr-length 1 (only 0, 3 = IPv4 and 15 = IPv6 are
    // valid), which DeserializeMessage rejects, so parsing stops right after the fuzzer's bytes.
    static std::vector<uint8_t> buf;
    constexpr size_t kPad = 512 * 1024;
    buf.assign(data, data + size);
    buf.resize(size + kPad, 0x01);
    Ptr<Packet> p = Create<Packet>(buf.data(), buf.size());
    PbbPacket pbb;
    p->RemoveHeader(pbb);
    std::ostringstream os;
    pbb.Print(os);
    Ptr<Packet> q = Create<Packet>();
    q->AddHeader(pbb);
    return 0;
}
