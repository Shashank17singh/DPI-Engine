#pragma once

#include <iomanip>
#include <ostream>
#include <string>

#include "types.h"

inline void printAppRow(std::ostream &out, DPI::AppType app, uint64_t count, uint64_t total) {
  const double pct = total > 0 ? 100.0 * count / total : 0;
  out << "║ " << std::setw(15) << std::left << DPI::appTypeToString(app)
      << std::setw(8) << std::right << count << " " << std::setw(5)
      << std::fixed << std::setprecision(1) << pct << "% "
      << std::setw(20) << std::left << std::string(static_cast<int>(pct / 5), '#')
      << "  ║\n";
}

inline void printDpiUsage(std::ostream &out, const char *program, const char *title,
                          const char *underline, const char *ipHelp, const char *extraOptions) {
  out << '\n' << title << '\n' << underline << "\n\nUsage: " << program
      << " <input.pcap> <output.pcap> [options]\n\nOptions:\n"
      << "  --block-ip <ip>        " << ipHelp << '\n'
      << "  --block-app <app>      Block application (YouTube, Facebook, etc.)\n"
      << "  --block-domain <dom>   Block domain (substring match)\n" << extraOptions
      << "\nExample:\n  " << program
      << " capture.pcap filtered.pcap --block-app YouTube --block-ip 192.168.1.50\n";
}
