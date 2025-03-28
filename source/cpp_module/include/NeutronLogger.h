#ifndef NEUTRON_LOGGER_H
#define NEUTRON_LOGGER_H

#include <sstream>
#include <string>
#include <iostream>

namespace Neutron {
    class Logger {
    public:
        Logger() = default;
        ~Logger() {
            if (!oss.str().empty()) {
                log(oss.str());
            }
        }

        // Overload << for various types
        template<typename T>
        Logger& operator<<(const T& value) {
            oss << value;
            return *this;
        }

        // Special case for manipulators like std::endl
        Logger& operator<<(std::ostream& (*manip)(std::ostream&)) {
            oss << manip;
            if (manip == static_cast<std::ostream& (*)(std::ostream&)>(std::endl)) {
                log(oss.str());
                oss.str(""); // Clear after logging
            }
            return *this;
        }

    private:
        std::ostringstream oss;

        static void log(const std::string& message) {
            std::cerr << "[NEUTRON] " << message << std::endl;
        }
    };
}

// Redefine NEUTRON_LOG to use the Logger class
#define NEUTRON_LOG Neutron::Logger()

#endif // NEUTRON_LOGGER_H
