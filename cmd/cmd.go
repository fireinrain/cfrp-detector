package main

import (
	"flag"
	"fmt"
	"os"

	"cfrp-detector"
)

func main() {
	ipStr := flag.String("ip", "", "IP address to check")
	port := flag.Int("port", 443, "Port to check (default 443)")
	domain := flag.String("domain", "", "【关键】你托管在 Cloudflare 上的域名 (例如 example.com)")
	flag.Parse()

	if *ipStr == "" {
		fmt.Println("Usage: cf-detector -ip <ip> -port <port> [-domain <yourdomain.com>]")
		os.Exit(1)
	}

	if *domain == "" {
		fmt.Println("⚠️ 警告: 未提供 -domain 参数。程序只能探测该 IP 是否属于 CF 节点，无法验证是否可用作你的优选 IP。")
		fmt.Println("--------------------------------------------------")
	}

	result, err := cfrpdetector.Detect(*ipStr, *port, *domain)
	if err != nil {
		fmt.Printf("Error detecting: %v\n", err)
		os.Exit(1)
	}

	fmt.Printf("Target: %s:%d\n", *ipStr, *port)
	fmt.Printf("Is Cloudflare Edge: %v\n", result.IsCloudflareEdge)

	if *domain != "" {
		fmt.Printf("Is Usable For '%s': %v (HTTP Status: %d)\n", *domain, result.IsUsable, result.HTTPStatusCode)
	} else {
		fmt.Printf("Is Usable: (need pass domain param)\n")
	}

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
		for _, r := range result.Reason {
			fmt.Printf("  - %s\n", r)
		}
	}
}
