// NeutronBridge.h
#pragma once
#include "NeutronDataTypes.h"
#include <string>
#include <vector>

namespace Neutron {
    std::vector<NeutronDataflowResult> analyzeFile(
        const std::string& filePath,
        const std::vector<std::string>& extraArgs);
}
