#pragma once
#ifndef OPELA_DEVICE_HPP
#define OPELA_DEVICE_HPP

#include <string>

namespace Opela {

class DeviceIdentity {
public:
    static std::string GetDeviceId();
    static std::string GetHwid();
};

} // namespace Opela

#endif // OPELA_DEVICE_HPP
