//
//  IOPCIEDeviceWrapper.hpp
//  AirportItlwm
//
//  PCI device wrapper for the Intel Wi-Fi controller.
//

#ifndef IOPCIE_WRAPPER_HPP
#define IOPCIE_WRAPPER_HPP

#include <IOKit/IOLib.h>
#include <IOKit/IOService.h>
#include <IOKit/IOTypes.h>
#include <IOKit/pci/IOPCIDevice.h>

#include <HAL/ItlHalService.hpp>

class IOPCIEDeviceWrapper final : public IOService {
    OSDeclareDefaultStructors(IOPCIEDeviceWrapper)

public:
    IOService *probe(IOService *provider, SInt32 *score) override;
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;
    IOWorkLoop *getWorkLoop() const override;
    IOReturn setPowerState(unsigned long state, IOService *device) override;
    void free() override;

public:
    ItlHalService *fHalService;
    IOPCIDevice *pciNub;

    // Returns a usable HAL for the next controller start.
    ItlHalService *halForStart();

private:
    enum Family {
        kFamilyNone = 0,
        kFamilyIwx = 1,
        kFamilyIwm = 2,
        kFamilyIwn = 3,
    };

    Family cardFamily;
    bool cardClaimed;

    ItlHalService *makeHal(Family family);
    bool claimCard();
    void releaseCard();
};

#endif
