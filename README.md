# Cloudflare Edge Detector (CFRP-Detector)

A Go library and CLI tool to detect if a given IP address belongs to the Cloudflare edge network and verify if it can be used as a front-end for your Cloudflare-hosted domain.

## Features

- **Automatic Protocol Detection**: Supports both TLS (HTTPS) and non-TLS (HTTP) Cloudflare CDN ports (e.g., 80, 8080, 8880, etc.).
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
go build -o cfrp-detector ./cmd/cmd.go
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

### Performance & Best Practices (Go Library)

As a senior developer, here are some tips for using this library efficiently:

- **Shared Resources**: The library uses a package-level shared `http.Client` and `http.Transport` with connection pooling enabled.
- **Cache Management**: Data (IP ranges and locations) is cached both in-memory and on-disk (`cfrpdata/`). Disk cache for IP ranges lasts 7 days, and locations last 3 days.
- **Concurrency**: `Detect` is thread-safe and can be called from multiple goroutines simultaneously.
- **Timeouts**: Default timeouts are tuned for a balance between reliability and performance (3s for dial, 10s total).

### Command Line Interface

```bash
./cfrp-detector [options] [target1 target2...]
```

> [!WARNING]
> **Important**: Due to Go's `flag` package logic, all named options (like `-domain`, `-o`, `-i`) **MUST** be placed before the positional IP:Port arguments.

- **Options**:
    - `-i`: Path to an input file (CSV or TXT).
        - CSV format: `ip,port`
        - TXT format: supports `ip:port`, `ip port`, or `ip,port`.
    - `-o`: Path to the output CSV file where results will be saved.
    - `-domain`: (Optional) Your domain hosted on Cloudflare to verify specific usability.
    - `-c`: (Optional) Number of concurrent detection tasks (default: 10).
- **Positional Arguments**: One or more `IP:Port` targets. Supports comma-separated strings.

**Examples:**

```bash
# Single target (Option before target)
./cfrp-detector -domain example.com 1.1.1.1:443

# Multiple targets via arguments (Options before targets)
./cfrp-detector -o results.csv 1.1.1.1:443 1.0.0.1:443,8.8.8.8:53

# Batch processing from file
./cfrp-detector -i targets.txt -domain myapp.com -o out.csv -c 20
```

### Go Library

#### Single Detection
```go
package main

import (
    "fmt"
    "log"
    "github.com/fireinrain/cfrp-detector"
)

func main() {
    result, err := cfrpdetector.Detect("1.1.1.1", 443, "example.com")
    if err != nil {
        log.Fatalf("Detection failed: %v", err)
    }
    // ... process result
}
```

#### Batch Detection
```go
func main() {
    targets := []cfrpdetector.BatchTarget{
        {IP: "1.1.1.1", Port: 443},
        {IP: "104.16.1.1", Port: 443},
    }
    
    // Perform concurrent detection using the library
    results := cfrpdetector.DetectBatch(targets, "example.com", 10)
    
    for _, res := range results {
        if res.Error != nil {
            fmt.Printf("Target %s failed: %v\n", res.Target.IP, res.Error)
            continue
        }
        fmt.Printf("Target %s | IsCF: %v | Usable: %v\n", 
            res.Target.IP, res.Result.IsCloudflareEdge, res.Result.IsUsable)
    }
}
```


#### Auto Batch Detection (Adaptive Concurrency)

```go
func main() {
    // Method 1: Using standard BatchTarget structs
    targets := []cfrpdetector.BatchTarget{
    {IP: "1.1.1.1", Port: 443},
    {IP: "104.16.1.1", Port: 443},
    }
    
    // AutoDetectBatch automatically calculates optimal concurrency (max 256)
    results1 := cfrpdetector.AutoDetectBatch(targets, "example.com")
    
    // Method 2: Convenience method for raw IP:Port strings
    ipPorts := []string{"1.1.1.1:443", "104.16.1.1", "8.8.8.8"}
    
    // AutoDetectBatchSimple parses strings and calculates concurrency automatically.
    // The second argument '443' acts as the default fallback port.
    results2 := cfrpdetector.AutoDetectBatchSimple(ipPorts, 443, "example.com")
    
    // ... process results as usual
}

```

#### Simple batch ips
```go
func main() {
    // 1. 准备你的 IP 列表 (支持混合格式)
    ipList := []string{
    "1.1.1.1",              // 纯 IP，会自动加上你设置的默认端口
    "104.16.2.2:8443",      // 自带端口，会优先使用这里的 8443
    "8.8.8.8",              // 随便混入一个非 CF IP 用于测试
    "[2606:4700::1111]:443",// 同样支持 IPv6 格式
    }
    
    // 2. 设置检测参数
    defaultPort := 443          // 如果切片里的字符串没写端口，就默认用 443
    domain := "example.com"     // 你放在 Cloudflare 上的域名 (用于验证可用性)
    
    // 3. 一键调用 (它会自动计算最佳并发数并执行)
    fmt.Printf("开始检测 %d 个目标...\n", len(ipList))
    results := cfrpdetector.AutoDetectBatchSimple(ipList, defaultPort, domain)
}


```


## Project Structure

- `detector.go`: The core library implementation.
- `cmd/cmd.go`: CLI implementation.
- `cfrpdata/`: Directory for cached IP ranges and location metadata.

## License

MIT License
