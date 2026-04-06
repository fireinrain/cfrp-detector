# Cloudflare Edge Detector (CFRP-Detector)

A Go library and CLI tool to detect if a given IP address belongs to the Cloudflare edge network and verify if it can be used as a front-end for your Cloudflare-hosted domain.

## Features

- **Official CIDR Check**: Verifies if the IP is within Cloudflare's published IPv4/IPv6 ranges.
- **TLS Fingerprinting**: Probes the target port for Cloudflare-specific TLS certificate traits.
- **HTTP Header Analysis**: Inspects HTTP response headers (e.g., `Server: cloudflare`, `CF-RAY`) to confirm Cloudflare presence.
- **Usability Verification**: Tests if the IP can successfully route traffic to your specific domain using SNI and Host header injection.
- **Edge Node Information**: Fetches data center location (Colo Code), city, and country information from Cloudflare's `/cdn-cgi/trace`.
- **Automatic Data Caching**: Locally caches Cloudflare's IP ranges and location data to minimize external API calls.

## Installation

### CLI Tool
To install the command-line tool, you can clone the repository and build it:

```bash
git clone https://github.com/your-username/cfrp-detector.git
cd cfrp-detector
go build -o cf-detector ./cmd/cmd.go
```

### Library
To use it as a library in your Go project:

```bash
go get github.com/your-username/cfrp-detector
```

## Usage

> [!IMPORTANT]
> A node is considered a **truly useful CFRP node** only if:
> 1. `Is Cloudflare Edge` is **true** (The IP belongs to Cloudflare).
> 2. `Is Usable` is **true** (Traffic can be successfully routed through your domain).
>
> If `Is Usable` is false, the IP might belong to Cloudflare but is likely blocking your specific domain or SNI.

### Command Line Interface

```bash
./cf-detector -ip <target-ip> [-port <port>] [-domain <your-domain.com>]
```

- `-ip`: The IP address you want to probe.
- `-port`: (Optional) The port to check (default: 443).
- `-domain`: (Optional) Your domain hosted on Cloudflare. Providing this allows the tool to verify if the IP is "usable" for your specific configuration by attempting a full SNI/Host handshake.

**Example:**
```bash
./cf-detector -ip 104.16.123.1 -domain example.com
```

### Go Library

```go
package main

import (
    "fmt"
    "log"
    "github.com/fireinrain/cfrp-detector"
)

func main() {
    ip := "1.1.1.1"
    port := 443
    domain := "example.com"

    result, err := cfrpdetector.Detect(ip, port, domain)
    if err != nil {
        log.Fatalf("Detection failed: %v", err)
    }

    if result.IsCloudflareEdge {
        fmt.Printf("IP %s is a Cloudflare edge node!\n", ip)
        if result.IsUsable {
            fmt.Println("✅ Successfully routed traffic using your domain.")
        }
        if result.EdgeInfo != nil {
            fmt.Printf("Data Center: %s (%s, %s)\n", 
                result.EdgeInfo.ColoCode, 
                result.EdgeInfo.City, 
                result.EdgeInfo.Country)
        }
    }
}
```

## Project Structure

- `detector.go`: The core library implementation.
- `cmd/cmd.go`: CLI implementation.
- `cfrpdata/`: Directory for cached IP ranges and location metadata.

## License

MIT License
