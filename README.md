<div align="center">

# DPI Engine - Multithreaded C++17 Packet Analyzer

**A C++17 deep packet inspection engine that rebuilds TCP and UDP flows from PCAP captures and classifies traffic by TLS SNI and HTTP Host**

![C++17](https://img.shields.io/badge/C%2B%2B17-Engine-00599C?style=for-the-badge&logo=cplusplus&logoColor=white)
![CMake](https://img.shields.io/badge/CMake-Build-064F8C?style=for-the-badge&logo=cmake&logoColor=white)
![Wireshark PCAP](https://img.shields.io/badge/Wireshark%20PCAP-Flow%20Parser-1679A7?style=for-the-badge&logo=wireshark&logoColor=white)
![GitHub Actions](https://img.shields.io/badge/GitHub%20Actions-CI%20Suite-2088FF?style=for-the-badge&logo=githubactions&logoColor=white)

</div>

---

![DPI Engine System Architecture](DPI-Engine.jpg)

![DPI Engine terminal output: packets read, forwarded, and dispatched per thread](dpi-engine.png)

---

## Verified scope and validation

- **Functional / data scope:** The [flow structures](include/types.h) and C++ engine reconstruct TCP and UDP flows from PCAP files, using TLS SNI and HTTP Host classification and a configurable multithreaded pipeline.
- **Automated validation:** 1 CTest target passed (the extractor assertion suite, not one individual assertion) ([GitHub Actions run, 2026-12-18](https://github.com/Shashank17singh/DPI-Engine/actions/runs/50376087148), commit `ce8c6b2`). No measured statement or branch coverage percentage was verified.
- **Measurement limits:** A [synthetic PCAP generator](generate_test_pcap.py) supports functional checks; no reproducible packet-throughput, sustained line-rate, or classification-accuracy benchmark is committed.

## Overview

DPI Engine is a multithreaded deep packet inspection system written in C++17. It ingests standard PCAP packet captures, reconstructs stateful L4 TCP and UDP network flows, and inspects application-layer payloads. By parsing TLS Client Hello handshakes (SNI extraction) and cleartext HTTP Host headers, the engine accurately classifies encrypted HTTPS and web traffic and enforces configurable filtering policies (Drop or Forward) based on destination domain, IP address, or application category.

To scale across multi-core processors, the engine decouples raw packet I/O from deep flow inspection using a multi-threaded Load Balancer and Fast Path architecture with consistent 5-tuple hashing.

---

## Architecture Overview

```mermaid
graph TD
    A[Raw PCAP File] -->|Read Packets| B(Reader Thread)
    B -->|Consistent Hash % LBs| C{Load Balancers}

    C -->|LB 0| D[LB Thread 0]
    C -->|LB 1| E[LB Thread 1]

    D -->|Hash % FPs| F{Fast Paths}
    E -->|Hash % FPs| F

    F -->|FP 0| G[Fast Path 0]
    F -->|FP 1| H[Fast Path 1]
    F -->|FP 2| I[Fast Path 2]

    G --> J(DPI Classification & Rules)
    H --> J
    I --> J

    J -->|Forward| K[Output Queue]
    J -->|Drop| L[Discard]

    K --> M(Writer Thread) --> N[Filtered PCAP]

    classDef io fill:#f9f0ff,stroke:#8a2be2,stroke-width:2px,color:#000;
    classDef core fill:#e1f5fe,stroke:#0288d1,stroke-width:2px,color:#000;
    classDef logic fill:#e8f5e9,stroke:#388e3c,stroke-width:2px,color:#000;

    class A,N io;
    class B,D,E,G,H,I,M core;
    class C,F,J logic;
```

Consistent hashing ensures that all packets belonging to the same TCP or UDP connection are routed deterministically to the same Fast Path worker thread, eliminating race conditions and avoiding lock contention on connection state tables.

---

## Features

| Feature | Description |
| ------- | ----------- |
| **Protocol Parsing** | Low-overhead zero-copy parsing of Ethernet (L2), IPv4 (L3), and TCP/UDP (L4) headers |
| **TLS SNI Extraction** | Deep inspection of TLS 1.2 and 1.3 Client Hello handshakes to extract Server Name Indication for encrypted flows |
| **Stateful Flow Tracking** | 5-tuple connection tables (`Src IP`, `Dst IP`, `Src Port`, `Dst Port`, `Protocol`) tracking TCP handshake states and packet counters |
| **Configurable Rule Firewall** | Rule evaluation supporting IP blacklists, domain substring matches, and high-level application categories |
| **Load Balanced Concurrency** | Dedicated Reader and Load Balancer threads dispatching to parallel Fast Path workers via lock-free or condition-variable bounded queues |
| **PCAP Generation Utilities** | Python test generators for synthetic multi-flow traffic with TLS and HTTP payloads |

---

## Technology Stack

| Component | Technology |
| --------- | ---------- |
| Language Standard | C++17 |
| Build System | CMake 3.16+ |
| Concurrency Primitives | `std::thread`, `std::mutex`, `std::condition_variable` |
| Test Harness | Python 3, scapy / custom socket generator |
| Binary Targets | `dpi_engine` (multi-threaded), `dpi_simple` (single-threaded) |

---

## Project Structure

```
DPI-Engine/
├── include/
│   ├── pcap_reader.h       # PCAP header and record structures
│   ├── packet_parser.h     # L2/L3/L4 protocol parsing headers
│   ├── sni_extractor.h     # TLS SNI and HTTP Host extraction
│   ├── platform.h          # Cross-platform endianness and networking macros
│   └── types.h             # FiveTuple, flow tracking models, and filter rules
├── src/
│   ├── dpi_mt.cpp          # Multi-threaded engine with Load Balancer and Fast Paths
│   ├── main_working.cpp    # Single-threaded reference implementation
│   ├── pcap_reader.cpp     # File parsing and validation
│   ├── packet_parser.cpp   # Network layer parsing logic
│   ├── sni_extractor.cpp   # L7 inspection routines
│   └── types.cpp           # IP formatting and application helpers
├── tests/
│   └── test_extractors.cpp # C++ extractor unit tests
├── CMakeLists.txt          # Build system configuration
├── generate_test_pcap.py   # Test PCAP generator script
└── README.md
```

---

## Setup and Installation

### Prerequisites

- C++17 compatible compiler (`g++`, `clang++`, or MSVC 2019+)
- CMake 3.16 or higher

### Build Instructions

```bash
git clone https://github.com/Shashank17singh/DPI-Engine.git
cd DPI-Engine

cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

This compiles both the multi-threaded production binary (`build/dpi_engine`) and the reference single-threaded binary (`build/dpi_simple`).

---

## Usage

Analyze and filter a PCAP file:

```bash
./build/dpi_engine input.pcap output.pcap
```

### Filtering and Firewall Rules

Supply command-line flags to selectively drop or forward traffic:

```bash
./build/dpi_engine input.pcap output.pcap \
    --block-app YouTube \
    --block-app TikTok \
    --block-ip 192.168.1.50 \
    --block-domain facebook
```

### Worker Thread Tuning

Configure the number of Load Balancer (LB) and Fast Path (FP) threads:

```bash
# 4 Load Balancers and 8 Fast Paths (32 processing worker threads)
./build/dpi_engine input.pcap output.pcap --lbs 4 --fps 8
```

---

## Running the Tests

Generate synthetic test captures:

```bash
python generate_test_pcap.py
```

Run the extractor verification suite:

```bash
cmake -B build -DBUILD_TESTS=ON
cmake --build build
./build/test_extractors
```

Run static Python lint checks:

```bash
ruff check .
```

---

## Deployment

The compiled binaries are self-contained with no external runtime dependencies beyond libc and the standard C++ runtime. For containerized testing:

```bash
docker build -t dpi-engine -f Dockerfile .
docker run --rm -v $(pwd):/data dpi-engine /data/input.pcap /data/output.pcap
```

---

## Operational Considerations & Limitations

- **IP Fragment Reassembly**: Packet reassembly handles contiguous segment streams; environments with high out-of-order IP fragmentation across jumbo MTU frames benefit from an extended circular reassembly buffer.
- **Encrypted SNI & ECH**: Modern TLS 1.3 Encrypted Client Hello (ECH) masks the Server Name Indication in encrypted payload wrappers, relying on IP reputation and DNS correlation telemetry for categorization.

---

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
