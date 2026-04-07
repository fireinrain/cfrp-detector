package main

import (
	"bufio"
	"encoding/csv"
	"flag"
	"fmt"
	"os"
	"strconv"
	"strings"

	cfrpdetector "cfrp-detector"
)

type Target struct {
	IP   string
	Port int
}

type JobResult struct {
	Target Target
	Result *cfrpdetector.Result
	Err    error
}

func main() {
	domain := flag.String("domain", "", "Cloudflare domain to verify usability (e.g. example.com)")
	flag.StringVar(domain, "d", "", "Shorthand for -domain")
	inputFile := flag.String("input", "", "Input file containing IP:Port targets (CSV or TXT)")
	flag.StringVar(inputFile, "i", "", "Shorthand for -input")
	outputFile := flag.String("output", "", "Output CSV file for results")
	flag.StringVar(inputFile, "o", "", "Shorthand for -output")
	concurrency := flag.Int("con", 1, "Number of concurrent detection tasks")
	flag.IntVar(concurrency, "c", 1, "Shorthand for -con")
	flag.Parse()

	// Pre-fetch CIDR data in background
	go func() {
		cfrpdetector.IsCloudflareIP("1.1.1.1")
	}()

	var targets []Target

	// 1. Parse targets from positional arguments
	args := flag.Args()
	for i := 0; i < len(args); i++ {
		arg := args[i]
		// Check if it's a standalone IP and the next arg is a port
		if !strings.ContainsAny(arg, ":, ") && i+1 < len(args) {
			if port, err := strconv.Atoi(args[i+1]); err == nil {
				targets = append(targets, Target{IP: arg, Port: port})
				i++ // skip next arg
				continue
			}
		}

		// Otherwise parse as a single string
		parts := strings.Split(arg, ",")
		for _, p := range parts {
			if t, err := parseTarget(p); err == nil {
				targets = append(targets, t)
			}
		}
	}

	// 2. Parse targets from input file
	if *inputFile != "" {
		fileTargets, err := parseInputFile(*inputFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "Error reading input file: %v\n", err)
			os.Exit(1)
		}
		targets = append(targets, fileTargets...)
	}

	if len(targets) == 0 {
		fmt.Println("Usage: cfrp-detector [options] [target1 target2...]")
		fmt.Println("Options:")
		flag.PrintDefaults()
		fmt.Println("\nExamples:")
		fmt.Println("  cfrp-detector 1.1.1.1:443")
		fmt.Println("  cfrp-detector 1.1.1.1:443 1.1.1.2:443")
		fmt.Println("  cfrp-detector 1.1.1.1:443 -d example.com")
		fmt.Println("  cfrp-detector -i ips.txt -o out.csv")
		fmt.Println("  cfrp-detector -i ips.txt -o out.csv -c 50")
		fmt.Println("  cfrp-detector 1.1.1.1 443 2.2.2.2:80 -o result.csv")
		os.Exit(1)
	}

	if *domain == "" {
		fmt.Println("⚠️  Warning: No -domain provided. Usability check will use default domain.")
	}

	// 3. Convert to library targets and detect
	libTargets := make([]cfrpdetector.BatchTarget, len(targets))
	for i, t := range targets {
		libTargets[i] = cfrpdetector.BatchTarget{IP: t.IP, Port: t.Port}
	}
	if *concurrency <= 0 {
		fmt.Println("⚠️  Warning: -c must be greater than 0. Default is 1.")
		return
	}
	var results []cfrpdetector.BatchResult
	//如果传递了concurrency
	if *concurrency > 1 {
		results = cfrpdetector.DetectBatch(libTargets, *domain, *concurrency)
	} else {
		results = cfrpdetector.AutoDetectBatch(libTargets, *domain)
	}

	// 4. Output results
	var jobResults []JobResult

	for _, r := range results {
		jr := JobResult{
			Target: Target{IP: r.Target.IP, Port: r.Target.Port},
			Result: r.Result,
			Err:    r.Error,
		}
		jobResults = append(jobResults, jr)

		if len(targets) == 1 {
			printDetailedResult(jr, *domain)
		}
	}

	if len(targets) > 1 {
		fmt.Printf("✅ Detection complete. Processed %d targets.\n", len(targets))
	}

	// 5. Write to CSV if requested
	if *outputFile != "" {
		if err := writeResultsToCSV(*outputFile, jobResults, *domain); err != nil {
			fmt.Fprintf(os.Stderr, "Error writing CSV: %v\n", err)
		} else {
			fmt.Printf("\n✅ Results saved to %s\n", *outputFile)
		}
	}
}

func parseTarget(s string) (Target, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Target{}, fmt.Errorf("empty target")
	}

	// Try common delimiters: ':', ',', ' '
	var ipPart, portPart string
	if strings.Contains(s, ":") {
		parts := strings.Split(s, ":")
		ipPart, portPart = parts[0], parts[1]
	} else if strings.Contains(s, ",") {
		parts := strings.Split(s, ",")
		ipPart, portPart = parts[0], parts[1]
	} else if strings.Contains(s, " ") {
		parts := strings.Fields(s)
		if len(parts) >= 2 {
			ipPart, portPart = parts[0], parts[1]
		}
	}

	if ipPart == "" || portPart == "" {
		return Target{}, fmt.Errorf("invalid target format: %s", s)
	}

	port, err := strconv.Atoi(portPart)
	if err != nil {
		return Target{}, fmt.Errorf("invalid port: %s", portPart)
	}

	return Target{IP: ipPart, Port: port}, nil
}

func parseInputFile(path string) ([]Target, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var targets []Target
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		if t, err := parseTarget(line); err == nil {
			targets = append(targets, t)
		}
	}
	return targets, scanner.Err()
}

func printDetailedResult(jr JobResult, domain string) {
	if jr.Err != nil {
		fmt.Printf("❌ Target: %s:%d | Error: %v\n", jr.Target.IP, jr.Target.Port, jr.Err)
		return
	}

	res := jr.Result
	fmt.Printf("Target: %s:%d\n", jr.Target.IP, jr.Target.Port)
	fmt.Printf("Is Cloudflare Edge: %v\n", res.IsCloudflareEdge)
	fmt.Printf("Is TLS Port:        %v\n", res.IsTLS)

	if domain != "" {
		fmt.Printf("Is Usable For '%s': %v (HTTP Status: %d)\n", domain, res.IsUsable, res.HTTPStatusCode)
	} else {
		fmt.Printf("Is Usable: (need pass domain param)\n")
	}

	fmt.Printf("Confidence: %s\n", res.Confidence)
	if res.ConfidenceReason != "" {
		fmt.Printf("Confidence Reason: %s\n", res.ConfidenceReason)
	}

	if res.EdgeInfo != nil {
		fmt.Println("Edge Node Info:")
		fmt.Printf("  - Data Center: %s\n", res.EdgeInfo.ColoCode)
		fmt.Printf("  - Region:      %s\n", res.EdgeInfo.Country)
		fmt.Printf("  - City:        %s\n", res.EdgeInfo.City)
		fmt.Printf("  - Latency:     %v\n", res.EdgeInfo.Latency)
	}

	if len(res.Reason) > 0 {
		fmt.Println("Detailed Evidence:")
		for _, r := range res.Reason {
			fmt.Printf("  - %s\n", r)
		}
	}
}

func writeResultsToCSV(path string, results []JobResult, domain string) error {
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	defer file.Close()

	writer := csv.NewWriter(file)
	defer writer.Flush()

	// Header
	header := []string{"IP", "Port", "IsCloudflare", "IsTLS", "IsUsable", "StatusCode", "Colo", "Country", "City", "Latency", "Confidence"}
	if err := writer.Write(header); err != nil {
		return err
	}

	for _, jr := range results {
		if jr.Err != nil {
			continue
		}
		res := jr.Result
		row := []string{
			jr.Target.IP,
			strconv.Itoa(jr.Target.Port),
			strconv.FormatBool(res.IsCloudflareEdge),
			strconv.FormatBool(res.IsTLS),
			strconv.FormatBool(res.IsUsable),
			strconv.Itoa(res.HTTPStatusCode),
		}

		if res.EdgeInfo != nil {
			row = append(row, res.EdgeInfo.ColoCode, res.EdgeInfo.Country, res.EdgeInfo.City, res.EdgeInfo.Latency.String())
		} else {
			row = append(row, "", "", "", "")
		}
		row = append(row, res.Confidence)

		if err := writer.Write(row); err != nil {
			return err
		}
	}

	return nil
}
