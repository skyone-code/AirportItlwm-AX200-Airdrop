//
//  AirportItlwmEthernetInterface.cpp
//  AirportItlwm
//
//  Ethernet data-link interface glue.
//

#include "AirportItlwmEthernetInterface.hpp"

#include <net80211/ieee80211_var.h>
#include <sys/_if_ether.h>

#ifdef AIRPORT_WCL
#include <IOKit/IOCommandGate.h>
extern IOCommandGate *_fCommandGate;
#endif

#define super IOEthernetInterface
OSDefineMetaClassAndStructors(AirportItlwmEthernetInterface, IOEthernetInterface);

namespace {

#ifdef AIRPORT_WCL

// A received packet is expected to carry a packet header and at least one Ethernet header.
// Packets split across several mbufs are copied into one linear buffer before delivery.
mbuf_t linearizeInput(mbuf_t packet, UInt32 requestedLength)
{
    const size_t total = requestedLength ? requestedLength : mbuf_pkthdr_len(packet);
    if (!(mbuf_flags(packet) & MBUF_PKTHDR) || total < ETHER_HDR_LEN) {
        mbuf_freem(packet);
        return nullptr;
    }

    if (mbuf_next(packet) == nullptr && mbuf_len(packet) >= total)
        return packet;

    unsigned int chunks = 1;
    mbuf_t linear = nullptr;
    if (mbuf_allocpacket(MBUF_DONTWAIT, total + ETHER_ALIGN, &chunks, &linear) != 0) {
        mbuf_freem(packet);
        return nullptr;
    }

    UInt8 *payload = static_cast<UInt8 *>(mbuf_data(linear)) + ETHER_ALIGN;
    const bool copyFailed = mbuf_copydata(packet, 0, total, payload) != 0 ||
                            mbuf_copy_pkthdr(linear, packet) != 0 ||
                            mbuf_setdata(linear, payload, total) != 0;
    if (copyFailed) {
        mbuf_freem(linear);
        mbuf_freem(packet);
        return nullptr;
    }

    mbuf_pkthdr_setlen(linear, total);
    mbuf_pkthdr_setheader(linear, nullptr);
    mbuf_freem(packet);
    return linear;
}

#endif

void publishAttachProperties(AirportItlwmEthernetInterface *self, IO80211SkywalkInterface *interface)
{
    UInt8 builtIn = 0;
    char name[IFNAMSIZ];

    interface->setProperty("built-in", &builtIn, sizeof(builtIn));
    snprintf(name, sizeof(name), "%s%u", ifnet_name(self->getIfnet()), ifnet_unit(self->getIfnet()));
    interface->setProperty("IOInterfaceName", name);
    interface->setProperty(kIOInterfaceUnit, (unsigned long long)ifnet_unit(self->getIfnet()), 8);
    interface->setProperty(kIOInterfaceNamePrefix, ifnet_name(self->getIfnet()));

    IOEthernetAddress address;
    IOEthernetController *controller = OSDynamicCast(IOEthernetController, self->getController());
    if (controller && controller->getHardwareAddress(&address) == kIOReturnSuccess)
        self->setProperty(kIOMACAddress, &address, kIOEthernetAddressSize);
}

} // namespace

bool AirportItlwmEthernetInterface::initWithSkywalkInterfaceAndProvider(
    IONetworkController *controller, IO80211SkywalkInterface *interface)
{
    const bool initialized = super::init(controller);
    if (initialized)
        this->interface = interface;
    isAttach = false;
    return initialized;
}

#ifdef AIRPORT_WCL
IOReturn AirportItlwmEthernetInterface::prepareBSDGated(
    OSObject *, void *arg0, void *, void *, void *)
{
    AirportItlwmEthernetInterface *self = static_cast<AirportItlwmEthernetInterface *>(arg0);
    IO80211Controller *controller = OSDynamicCast(IO80211Controller, self->getController());
    IOWorkLoop *loop = controller ? controller->getWorkQueue() : nullptr;
    if (!loop || !loop->inGate() || loop->onThread())
        return kIOReturnNotPermitted;
    return self->interface->prepareBSDInterface(self->getIfnet(), 0);
}
#endif

IOReturn AirportItlwmEthernetInterface::attachToDataLinkLayer(IOOptionBits options, void *parameter)
{
    XYLog("%s\n", __FUNCTION__);

#ifdef AIRPORT_WCL
    if (!setInterfaceSubType(3))
        return kIOReturnNotReady;
#endif

    IOReturn result = super::attachToDataLinkLayer(options, parameter);

    if (result == kIOReturnSuccess && interface) {
        publishAttachProperties(this, interface);

#ifdef AIRPORT_WCL
        result = _fCommandGate ? _fCommandGate->runAction(prepareBSDGated, this) : kIOReturnNotReady;
        if (result != kIOReturnSuccess) {
            super::detachFromDataLinkLayer(options, parameter);
            isAttach = false;
            return result;
        }
        isAttach = true;
        interface->registerService();
#else
        interface->registerService();
        interface->prepareBSDInterface(getIfnet(), 0);
#endif
    }

#ifdef AIRPORT_WCL
    isAttach = result == kIOReturnSuccess;
#else
    isAttach = true;
#endif
    return result;
}

void AirportItlwmEthernetInterface::detachFromDataLinkLayer(IOOptionBits options, void *parameter)
{
    super::detachFromDataLinkLayer(options, parameter);
    isAttach = false;
}

IOService *AirportItlwmEthernetInterface::getProvider() const
{
    return isAttach ? interface : super::getProvider();
}

errno_t AirportItlwmEthernetInterface::bpfOutputPacket(ifnet_t ifp, u_int32_t dataLinkType, mbuf_t packet)
{
    XYLog("%s data_link_type: %d\n", __FUNCTION__, dataLinkType);
    AirportItlwmEthernetInterface *self = static_cast<AirportItlwmEthernetInterface *>(ifnet_softc(ifp));
    return self->enqueueOutputPacket(packet);
}

errno_t AirportItlwmEthernetInterface::bpfTap(ifnet_t, u_int32_t dataLinkType, bpf_tap_mode direction)
{
    XYLog("%s data_link_type: %d direction: %d\n", __FUNCTION__, dataLinkType, direction);
    return 0;
}

bool AirportItlwmEthernetInterface::setLinkState(IO80211LinkState state)
{
    const u_int32_t flags = ifnet_flags(getIfnet());
    if (state == kIO80211NetworkLinkUp)
        ifnet_set_flags(getIfnet(), flags | IFF_UP | IFF_RUNNING, IFF_UP | IFF_RUNNING);
    else
        ifnet_set_flags(getIfnet(), flags & ~(IFF_UP | IFF_RUNNING), 0);
    return true;
}

UInt32 AirportItlwmEthernetInterface::inputPacket(
    mbuf_t packet, UInt32 length, IOOptionBits options, void *param)
{
#ifdef AIRPORT_WCL
    if (!packet)
        return 0;
    if (!getIfnet()) {
        mbuf_freem(packet);
        return 0;
    }

    const bool packetIsParam = param == packet;
    packet = linearizeInput(packet, length);
    if (!packet) {
        IONetworkData *statsData = getParameter(kIONetworkStatsKey);
        IONetworkStats *stats = statsData ? (IONetworkStats *)statsData->getBuffer() : nullptr;
        if (stats)
            stats->inputErrors++;
        return 0;
    }
    if (packetIsParam)
        param = packet;
#endif

    return IOEthernetInterface::inputPacket(packet, length, options, param);
}
