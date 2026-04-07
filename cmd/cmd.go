package main

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	cfrpdetector "cfrp-detector"
)

// -----------------------------------------------------------------------------
// Models
// -----------------------------------------------------------------------------

type Config struct {
	Domain      string
	InputFile   string
	OutputFile  string
	Concurrency int
	Args        []string
}

type Target struct {
	IP   string `json:"ip"`
	Port int    `json:"port"`
}

type JobResult struct {
	Target Target
	Result *cfrpdetector.Result
	Err    error
}

// ExportRecord 是用于统一 JSON/CSV/TXT 导出的扁平化数据结构
type ExportRecord struct {
	IP               string `json:"ip"`
	Port             int    `json:"port"`
	IsCloudflareEdge bool   `json:"is_cloudflare_edge"`
	IsTLS            bool   `json:"is_tls"`
	IsUsable         bool   `json:"is_usable"`
	StatusCode       int    `json:"status_code"`
	Colo             string `json:"colo,omitempty"`
	Country          string `json:"country,omitempty"`
	City             string `json:"city,omitempty"`
	Latency          string `json:"latency,omitempty"`
	Confidence       string `json:"confidence"`
	Error            string `json:"error,omitempty"`
}

// -----------------------------------------------------------------------------
// Entry Point
// -----------------------------------------------------------------------------

func main() {
	cfg := parseFlags()

	// 1. 收集目标 (统一处理命令行参数与多格式文件输入)
	targets, err := collectTargets(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error collecting targets: %v\n", err)
		os.Exit(1)
	}

	if len(targets) == 0 {
		printUsage()
		os.Exit(1)
	}

	if cfg.Domain == "" {
		fmt.Println("⚠️  Warning: No -domain/-d provided. Check will use default domain www.cloudflare.com.")
		cfg.Domain = "www.cloudflare.com"
	}

	// 2. 执行核心检测逻辑
	jobResults := executeDetection(targets, cfg)

	// 3. 输出结果 (控制台打印 & 多格式文件导出)
	handleOutput(targets, jobResults, cfg)
}

// -----------------------------------------------------------------------------
// 1. Configuration & Flag Parsing
// -----------------------------------------------------------------------------

func parseFlags() Config {
	var cfg Config

	flag.StringVar(&cfg.Domain, "domain", "", "Cloudflare domain to verify usability (default www.cloudflare.com)")
	flag.StringVar(&cfg.Domain, "d", "", "Shorthand for -domain")

	flag.StringVar(&cfg.InputFile, "input", "", "Input file containing IP:Port targets (CSV, TXT, or JSON)")
	flag.StringVar(&cfg.InputFile, "i", "", "Shorthand for -input")

	flag.StringVar(&cfg.OutputFile, "output", "", "Output file for results (CSV, TXT, or JSON)")
	flag.StringVar(&cfg.OutputFile, "o", "", "Shorthand for -output")

	flag.IntVar(&cfg.Concurrency, "con", 1, "Number of concurrent detection tasks")
	flag.IntVar(&cfg.Concurrency, "c", 1, "Shorthand for -con")

	flag.Parse()
	cfg.Args = flag.Args()

	return cfg
}

func printUsage() {
	fmt.Println("Usage: cfrp-detector [options] [target1 target2...]")
	fmt.Println("Options:")
	flag.PrintDefaults()
	fmt.Println("\nExamples:")
	fmt.Println("  cfrp-detector 1.1.1.1:443")
	fmt.Println("  cfrp-detector 1.1.1.1:443 1.1.1.2:443")
	fmt.Println("  cfrp-detector 1.1.1.1:443 -d example.com")
	fmt.Println("  cfrp-detector -i ips.txt -o out.csv")
	fmt.Println("  cfrp-detector -i ips.json -o out.json -c 50")
	fmt.Println("  cfrp-detector 1.1.1.1 443 2.2.2.2:80 -o result.txt")
}

// -----------------------------------------------------------------------------
// 2. Input Processing Layer
// -----------------------------------------------------------------------------

func collectTargets(cfg Config) ([]Target, error) {
	var targets []Target

	// 2.1 解析命令行后缀参数
	cliTargets := parseArgs(cfg.Args)
	targets = append(targets, cliTargets...)

	// 2.2 解析输入文件 (智能识别后缀)
	if cfg.InputFile != "" {
		fileTargets, err := parseInputFile(cfg.InputFile)
		if err != nil {
			return nil, fmt.Errorf("failed to read input file: %w", err)
		}
		targets = append(targets, fileTargets...)
	}

	return targets, nil
}

func parseArgs(args []string) []Target {
	var targets []Target
	for i := 0; i < len(args); i++ {
		arg := args[i]

		if !strings.ContainsAny(arg, ":, ") && i+1 < len(args) {
			if port, err := strconv.Atoi(args[i+1]); err == nil {
				targets = append(targets, Target{IP: arg, Port: port})
				i++
				continue
			}
		}

		parts := strings.Split(arg, ",")
		for _, p := range parts {
			if t, err := parseSingleTargetStr(p); err == nil {
				targets = append(targets, t)
			}
		}
	}
	return targets
}

func parseInputFile(path string) ([]Target, error) {
	ext := strings.ToLower(filepath.Ext(path))

	// 如果是 JSON 文件，走专门的解析通道
	if ext == ".json" {
		return parseJSONInput(path)
	}

	// TXT 或 CSV 走按行处理通道
	return parseTextOrCSVInput(path)
}

func parseJSONInput(path string) ([]Target, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	// 尝试解析 1: 标准对象数组 [{"ip": "1.1.1.1", "port": 443}]
	var structTargets []Target
	if err := json.Unmarshal(data, &structTargets); err == nil && len(structTargets) > 0 {
		// 校验是否解析到了有效数据
		if structTargets[0].IP != "" && structTargets[0].Port != 0 {
			return structTargets, nil
		}
	}

	// 尝试解析 2: 降级兼容纯字符串数组 ["1.1.1.1:443", "1.0.0.1:80"]
	var strTargets []string
	if err := json.Unmarshal(data, &strTargets); err == nil {
		var targets []Target
		for _, s := range strTargets {
			if t, err := parseSingleTargetStr(s); err == nil {
				targets = append(targets, t)
			}
		}
		return targets, nil
	}

	return nil, fmt.Errorf("invalid json format: must be array of {\"ip\":\"...\", \"port\":...} or string array")
}

func parseTextOrCSVInput(path string) ([]Target, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	var targets []Target
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		if t, err := parseSingleTargetStr(line); err == nil {
			targets = append(targets, t)
		}
	}
	return targets, scanner.Err()
}

func parseSingleTargetStr(s string) (Target, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Target{}, fmt.Errorf("empty target")
	}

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
		return Target{}, fmt.Errorf("invalid format: %s", s)
	}

	port, err := strconv.Atoi(portPart)
	if err != nil {
		return Target{}, fmt.Errorf("invalid port: %s", portPart)
	}

	return Target{IP: ipPart, Port: port}, nil
}

// -----------------------------------------------------------------------------
// 3. Execution Layer
// -----------------------------------------------------------------------------

func executeDetection(targets []Target, cfg Config) []JobResult {
	if cfg.Concurrency <= 0 {
		fmt.Println("⚠️  Warning: -c must be greater than 0. Defaulting to 1.")
		cfg.Concurrency = 1
	}

	libTargets := make([]cfrpdetector.BatchTarget, len(targets))
	for i, t := range targets {
		libTargets[i] = cfrpdetector.BatchTarget{IP: t.IP, Port: t.Port}
	}

	var results []cfrpdetector.BatchResult
	if cfg.Concurrency > 1 {
		results = cfrpdetector.DetectBatch(libTargets, cfg.Domain, cfg.Concurrency)
	} else {
		results = cfrpdetector.AutoDetectBatch(libTargets, cfg.Domain)
	}

	jobResults := make([]JobResult, 0, len(results))
	for _, r := range results {
		jobResults = append(jobResults, JobResult{
			Target: Target{IP: r.Target.IP, Port: r.Target.Port},
			Result: r.Result,
			Err:    r.Error,
		})
	}

	return jobResults
}

// -----------------------------------------------------------------------------
// 4. Output & Presentation Layer
// -----------------------------------------------------------------------------

func handleOutput(targets []Target, results []JobResult, cfg Config) {
	if len(targets) == 1 {
		printDetailedResult(results[0], cfg.Domain)
	} else {
		fmt.Printf("✅ Detection complete. Processed %d targets.\n", len(targets))
	}

	if cfg.OutputFile != "" {
		if err := writeResultsToFile(cfg.OutputFile, results); err != nil {
			fmt.Fprintf(os.Stderr, "Error writing output file: %v\n", err)
		} else {
			fmt.Printf("\n✅ Results saved to %s\n", cfg.OutputFile)
		}
	}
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

// -----------------------------------------------------------------------------
// 5. File Exporters
// -----------------------------------------------------------------------------

func writeResultsToFile(path string, results []JobResult) error {
	ext := strings.ToLower(filepath.Ext(path))

	// 将内部业务结果转换为扁平化的导出模型
	var records []ExportRecord
	for _, jr := range results {
		records = append(records, buildExportRecord(jr))
	}

	// 根据扩展名路由到相应的导出逻辑
	switch ext {
	case ".json":
		return writeJSON(path, records)
	case ".txt":
		return writeTXT(path, records)
	case ".csv":
		fallthrough
	default: // 默认 fallback 为 CSV 格式
		return writeCSV(path, records)
	}
}

func buildExportRecord(jr JobResult) ExportRecord {
	rec := ExportRecord{
		IP:   jr.Target.IP,
		Port: jr.Target.Port,
	}

	if jr.Err != nil {
		rec.Error = jr.Err.Error()
		return rec
	}

	res := jr.Result
	rec.IsCloudflareEdge = res.IsCloudflareEdge
	rec.IsTLS = res.IsTLS
	rec.IsUsable = res.IsUsable
	rec.StatusCode = res.HTTPStatusCode
	rec.Confidence = res.Confidence

	if res.EdgeInfo != nil {
		rec.Colo = res.EdgeInfo.ColoCode
		rec.Country = res.EdgeInfo.Country
		rec.City = res.EdgeInfo.City
		rec.Latency = res.EdgeInfo.Latency.String()
	}
	return rec
}

func writeJSON(path string, records []ExportRecord) error {
	data, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0644)
}

func writeTXT(path string, records []ExportRecord) error {
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	defer file.Close()

	writer := bufio.NewWriter(file)
	defer writer.Flush()

	for _, rec := range records {
		if rec.Error != "" {
			writer.WriteString(fmt.Sprintf("%s:%d | Error: %s\n", rec.IP, rec.Port, rec.Error))
			continue
		}

		line := fmt.Sprintf("%s:%d | CF: %v | Usable: %v | Status: %d | Colo: %s | Latency: %s\n",
			rec.IP, rec.Port, rec.IsCloudflareEdge, rec.IsUsable, rec.StatusCode, rec.Colo, rec.Latency)
		writer.WriteString(line)
	}
	return nil
}

func writeCSV(path string, records []ExportRecord) error {
	file, err := os.Create(path)
	if err != nil {
		return err
	}
	defer file.Close()

	writer := csv.NewWriter(file)
	defer writer.Flush()

	header := []string{"IP", "Port", "IsCloudflare", "IsTLS", "IsUsable", "StatusCode", "Colo", "Country", "City", "Latency", "Confidence", "Error"}
	if err := writer.Write(header); err != nil {
		return err
	}

	for _, rec := range records {
		row := []string{
			rec.IP,
			strconv.Itoa(rec.Port),
			strconv.FormatBool(rec.IsCloudflareEdge),
			strconv.FormatBool(rec.IsTLS),
			strconv.FormatBool(rec.IsUsable),
			strconv.Itoa(rec.StatusCode),
			rec.Colo,
			rec.Country,
			rec.City,
			rec.Latency,
			rec.Confidence,
			rec.Error,
		}
		if err := writer.Write(row); err != nil {
			return err
		}
	}
	return nil
}
