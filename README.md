# Cloudflare Edge Detector (CFRP-Detector)

A Go library and CLI tool to detect if a given IP address belongs to the Cloudflare edge network and verify if it can be used as a front-end for your Cloudflare-hosted domain.

## Project Background

With the increasing use of Cloudflare's CDN and edge network, it's important to be able to identify Cloudflare edge nodes and verify their usability for specific domains. This tool provides a comprehensive solution for detecting Cloudflare edge nodes and validating their ability to route traffic to your Cloudflare-hosted domains.

## Features

- **Automatic Protocol Detection**: Supports both TLS (HTTPS) and non-TLS (HTTP) Cloudflare CDN ports (e.g., 80, 8080, 8880, etc.).
- **Official CIDR Check**: Verifies if the IP is within Cloudflare's published IPv4/IPv6 ranges.
- **TLS Fingerprinting**: Probes the target port for Cloudflare-specific TLS certificate traits.
- **HTTP Header Analysis**: Inspects HTTP response headers (e.g., `Server: cloudflare`, `CF-RAY`) to confirm Cloudflare presence.
- **Usability Verification**: Tests if the IP can successfully route traffic to your specific domain using SNI and Host header injection.
- **Edge Node Information**: Fetches data center location (Colo Code), city, and country information from Cloudflare's `/cdn-cgi/trace`.
- **Automatic Data Caching**: Locally caches Cloudflare's IP ranges and location data to minimize external API calls.

## Technical Highlights

- **High Performance**: Uses concurrent detection with adaptive concurrency control for optimal performance.
- **Reliable Caching**: Implements both in-memory and on-disk caching to reduce network requests.
- **Efficient Connection Management**: Uses lightweight connections for single probes to avoid connection pool bloat.
- **Comprehensive Error Handling**: Provides detailed error messages and recovery mechanisms.
- **Scalable Architecture**: Designed to handle large-scale batch detection efficiently.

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
go get github.com/fireinrain/cfrp-detector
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
    - `-domain`, `-d`: Cloudflare domain to verify usability (e.g. example.com)
    - `-input`, `-i`: Input file containing IP:Port targets (CSV, TXT, or JSON)
    - `-output`, `-o`: Output file for results (CSV, TXT, or JSON)
    - `-con`, `-c`: Number of concurrent detection tasks (default: 1)
- **Positional Arguments**: One or more `IP:Port` targets. Supports comma-separated strings and `IP Port` format.

**Input File Formats:**
- **JSON**: Supports either `[{"ip": "1.1.1.1", "port": 443}]` or `["1.1.1.1:443", "1.0.0.1:80"]`
- **TXT/CSV**: Supports `ip:port`, `ip,port`, or `ip port` formats

**Output File Formats:**
- **JSON**: Detailed structured data
- **TXT**: Concise text format
- **CSV**: Comma-separated values with headers

**Examples:**

```bash
# Single target
./cfrp-detector 1.1.1.1:443

# Multiple targets
./cfrp-detector 1.1.1.1:443 1.1.1.2:443

# With domain verification
./cfrp-detector 1.1.1.1:443 -d example.com

# From input file
./cfrp-detector -i ips.txt -o out.csv

# With JSON input and output
./cfrp-detector -i ips.json -o out.json -c 50

# Mixed format arguments
./cfrp-detector 1.1.1.1 443 2.2.2.2:80 -o result.txt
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
    
    fmt.Printf("Is Cloudflare Edge: %v\n", result.IsCloudflareEdge)
    fmt.Printf("Is TLS: %v\n", result.IsTLS)
    fmt.Printf("Is Usable For 'example.com': %v (HTTP Status: %d)\n", result.IsUsable, result.HTTPStatusCode)
    fmt.Printf("Confidence: %s\n", result.Confidence)
    if result.ConfidenceReason != "" {
        fmt.Printf("Confidence Reason: %s\n", result.ConfidenceReason)
    }
    
    if result.EdgeInfo != nil {
        fmt.Println("Edge Node Info:")
        fmt.Printf("  - Data Center: %s\n", result.EdgeInfo.ColoCode)
        fmt.Printf("  - Region:      %s\n", result.EdgeInfo.Country)
        fmt.Printf("  - City:        %s\n", result.EdgeInfo.City)
        fmt.Printf("  - Latency:     %v\n", result.EdgeInfo.Latency)
    }
    
    if len(result.Reason) > 0 {
        fmt.Println("Detailed Evidence:")
        for _, reason := range result.Reason {
            fmt.Printf("  - %s\n", reason)
        }
    }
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
            fmt.Printf("Target %s:%d failed: %v\n", res.Target.IP, res.Target.Port, res.Error)
            continue
        }
        fmt.Printf("Target %s:%d | IsCF: %v | Usable: %v | Confidence: %s\n", 
            res.Target.IP, res.Target.Port, 
            res.Result.IsCloudflareEdge, res.Result.IsUsable,
            res.Result.Confidence)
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
    
    // 4. 处理结果
    for _, res := range results {
        if res.Error != nil {
            fmt.Printf("Error detecting %s:%d: %v\n", res.Target.IP, res.Target.Port, res.Error)
            continue
        }
        
        fmt.Printf("\nTarget: %s:%d\n", res.Target.IP, res.Target.Port)
        fmt.Printf("Is Cloudflare Edge: %v\n", res.Result.IsCloudflareEdge)
        fmt.Printf("Is Usable: %v\n", res.Result.IsUsable)
        fmt.Printf("Confidence: %s\n", res.Result.Confidence)
        if res.Result.EdgeInfo != nil {
            fmt.Printf("Location: %s, %s, %s\n", res.Result.EdgeInfo.City, 
                res.Result.EdgeInfo.Region, res.Result.EdgeInfo.Country)
            fmt.Printf("Latency: %v\n", res.Result.EdgeInfo.Latency)
        }
    }
}
```


## Project Structure

- `detector.go`: The core library implementation.
- `cmd/cmd.go`: CLI implementation with support for multiple input/output formats.
- `cfrpdata/`: Directory for cached IP ranges and location metadata.

## Speed Test Features

The library now includes a comprehensive speed testing functionality to help you evaluate the performance of Cloudflare edge nodes.

### Simple Speed Test

The `BatchSpeedTestSimple` function allows you to directly test the download speed of IP:Port combinations without prior Cloudflare detection.

```go
func main() {
    // 准备 IP 列表
    ipList := []string{
        "1.1.1.1:443",
        "104.16.2.2:443",
        "104.16.3.3:443",
    }
    
    // 测速参数
    defaultPort := 443
    targetURL := "speed.cloudflare.com/__down?bytes=10485760" // 10MB test file
    concurrency := 10 // 并发测速数
    threadsPerIP := 5 // 每个 IP 的测速线程数
    isTLS := true // 使用 HTTPS
    
    // 执行测速
    results := cfrpdetector.BatchSpeedTestSimple(ipList, defaultPort, targetURL, concurrency, threadsPerIP, isTLS)
    
    // 输出结果
    fmt.Println("\n测速结果 (按速度降序):")
    for i, result := range results {
        fmt.Printf("%d. %s:%d - %.2f kB/s\n", i+1, result.IP, result.Port, result.DownloadSpeed)
    }
}
```

### Speed Test Parameters

- `ipPorts`: Slice of IP:Port strings
- `defaultPort`: Default port to use if not specified in strings
- `targetURL`: URL of the test file to download
- `concurrency`: Number of concurrent speed tests
- `threadsPerIP`: Number of download threads per IP
- `isTLS`: Whether to use HTTPS for the speed test

### Speed Test Results

The `SimpleSpeedResult` struct contains:
- `IP`: The IP address tested
- `Port`: The port tested
- `DownloadSpeed`: Download speed in kB/s

## Fast Detector Features

The library now includes a high-performance `fast_detector` module that provides extremely fast Cloudflare edge node detection and speed testing capabilities.

### Key Features

- **Ultra-fast Detection**: Uses a "one-hit" approach that sends only a single `/cdn-cgi/trace` request and immediately discards failed attempts
- **High Concurrency**: Supports very high concurrency levels (default 100) for batch processing
- **Efficient Connection Handling**: Uses connection hijacking to avoid secondary dialing
- **File Descriptor Optimization**: Automatically increases system file descriptor limits for better performance
- **Adaptive Concurrency**: Automatically calculates optimal concurrency based on task size

### Fast Detection Usage

```go
func main() {
    // 准备 IP 列表
    ipList := []string{
        "1.1.1.1:443",
        "104.16.2.2:443",
        "104.16.3.3:443",
    }
    
    // 配置参数
    defaultPort := 443
    domain := "example.com" // 你的 Cloudflare 域名
    isTLS := true // 使用 HTTPS
    
    // 执行极速探测
    results := cfrpdetector.AutoFastDetectBatchSimple(ipList, defaultPort, domain, isTLS)
    
    // 输出结果
    fmt.Println("\n极速探测结果:")
    for _, res := range results {
        if res.Error != nil {
            fmt.Printf("%s:%d - Error: %v\n", res.Target.IP, res.Target.Port, res.Error)
            continue
        }
        
        if res.Result.IsCloudflareEdge && res.Result.IsUsable {
            fmt.Printf("%s:%d - Cloudflare Edge: %v | Usable: %v | Colo: %s | Latency: %v\n", 
                res.Target.IP, res.Target.Port, 
                res.Result.IsCloudflareEdge, res.Result.IsUsable,
                res.Result.EdgeInfo.ColoCode, res.Result.EdgeInfo.Latency)
        }
    }
}
```

### Fast Speed Test Usage

```go
func main() {
    // 先执行极速探测
    ipList := []string{
        "1.1.1.1:443",
        "104.16.2.2:443",
        "104.16.3.3:443",
    }
    
    results := cfrpdetector.AutoFastDetectBatchSimple(ipList, 443, "example.com", true)
    
    // 对探测结果进行极速测速
    targetURL := "speed.cloudflare.com/__down?bytes=10485760" // 10MB test file
    speedResults := cfrpdetector.AutoFastSpeedTestBatchKept(results, targetURL, true)
    
    // 输出测速结果
    fmt.Println("\n极速测速结果 (按速度降序):")
    for _, res := range speedResults {
        if res.Error != nil || res.Result == nil || !res.Result.IsUsable {
            continue
        }
        
        speed := res.Result.EdgeInfo.DownloadSpeed
        fmt.Printf("%s:%d - %.2f B/s | Colo: %s | Latency: %v\n", 
            res.Target.IP, res.Target.Port, 
            speed, res.Result.EdgeInfo.ColoCode, res.Result.EdgeInfo.Latency)
    }
}
```

### Fast Detector Functions

- **`FastDetect`**: Performs ultra-fast single target detection
- **`FastDetectBatch`**: Performs high-concurrency batch detection
- **`AutoFastDetectBatch`**: Adaptive concurrency version of batch detection
- **`AutoFastDetectBatchSimple`**: Convenience method for string IP:Port formats
- **`FastSpeedTestSingleIP`**: Ultra-fast single IP speed test
- **`FastSpeedTestBatchKept`**: High-concurrency batch speed test
- **`AutoFastSpeedTestBatchKept`**: Adaptive concurrency version of batch speed test
- **`IncreaseFDLimit`**: Increases system file descriptor limits for better performance

## License

MIT License