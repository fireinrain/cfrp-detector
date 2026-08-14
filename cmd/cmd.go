package main

import (
	"bufio"
	"encoding/csv"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	cfrpdetector "cfrp-detector"
)

// -----------------------------------------------------------------------------
// Models
// -----------------------------------------------------------------------------

type Config struct {
	Domain       string
	InputFile    string
	OutputFile   string
	Concurrency  int
	Speedtest    int
	SpeedtestUrl string
	Args         []string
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
	DownloadSpeed    string `json:"download_speed,omitempty"`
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
		fmt.Printf("Error collecting targets: %v\n", err)
		return
	}

	if len(targets) == 0 {
		printUsage()
		return
	}

	if cfg.Domain == "" {
		fmt.Println("⚠️  Warning: No -domain/-d provided. Check will use default domain www.cloudflare.com.")
		cfg.Domain = "www.cloudflare.com"
	}
	if len(targets) > 1000 {
		cfrpdetector.IncreaseFDLimit(10000)
	}
	// 2. 执行核心检测逻辑
	jobResults := executeDetection(targets, cfg)

	// 3. 执行测速逻辑 (如果启用了测速)
	if cfg.Speedtest > 0 {
		jobResults = executeSpeedTest(jobResults, cfg)
	}

	// 4. 输出结果 (控制台打印 & 多格式文件导出)
	handleOutput(targets, jobResults, cfg)
}

func executeSpeedTest(results []JobResult, cfg Config) []JobResult {
	// 1. 准备测速参数
	targetURL := cfg.SpeedtestUrl
	if targetURL == "" {
		// 【修复3】替换为具体字符串，避免未定义常量导致的编译错误
		targetURL = cfrpdetector.SpeedTestUrl
	}

	// 2. 转换为库模型
	var libTargets []cfrpdetector.BatchResult
	for _, jr := range results {
		libTargets = append(libTargets, cfrpdetector.BatchResult{
			Target: cfrpdetector.BatchTarget{IP: jr.Target.IP, Port: jr.Target.Port},
			Result: jr.Result,
			Error:  jr.Err,
		})
	}

	// 3. 一键调用，返回的已经是更新且排好序的全量数据
	speedResults := cfrpdetector.AutoBatchSpeedTestKept(libTargets, targetURL, cfg.Speedtest, true)
	//speedResults := cfrpdetector.AutoFastSpeedTestBatchKept(libTargets, targetURL, true)

	// 4. 转换回 JobResult 并返回
	var finalJobResults []JobResult
	for _, sr := range speedResults {
		finalJobResults = append(finalJobResults, JobResult{
			Target: Target{IP: sr.Target.IP, Port: sr.Target.Port},
			Result: sr.Result,
			Err:    sr.Error,
		})
	}

	return finalJobResults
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

	flag.IntVar(&cfg.Speedtest, "speedtest", 0, "thread of speedtest per IP, 0 is no speedtest")
	flag.IntVar(&cfg.Speedtest, "s", 0, "Shorthand for -speedtest")

	flag.StringVar(&cfg.SpeedtestUrl, "speedtesturl", "", "Speedtest URL to use for download speed measurement")
	flag.StringVar(&cfg.SpeedtestUrl, "surl", "", "Shorthand for -speedtesturl")

	flag.Parse()
	cfg.Args = flag.Args()

	return cfg
}

func printUsage() {
	fmt.Println("Usage: cfrp-detector [options] [target1 target2...]")
	fmt.Println("\nOptions:")
	flag.PrintDefaults()

	fmt.Println("\nExamples:")
	fmt.Println("  [基础探测]")
	fmt.Println("  cfrp-detector 1.1.1.1:443")
	fmt.Println("  cfrp-detector 1.1.1.1:443 1.0.0.1:443")
	fmt.Println("  cfrp-detector 1.1.1.1 443 2.2.2.2:80")

	fmt.Println("\n  [可用性穿透测试]")
	fmt.Println("  cfrp-detector 1.1.1.1:443 -d example.com")

	fmt.Println("\n  [批量处理与文件导出 (支持 TXT/CSV/JSON)]")
	fmt.Println("  cfrp-detector -i ips.txt -o out.csv")
	fmt.Println("  cfrp-detector -i ips.json -o out.json -c 50")

	fmt.Println("\n  [高阶: 探测 + 并发测速优选流水线]")
	fmt.Println("  # 对单个 IP 启动 5 个线程测速")
	fmt.Println("  cfrp-detector 1.1.1.1:443 -s 5")
	fmt.Println("  # 100并发探测文件内 IP，对存活节点分配 3 线程测速，并导出 CSV")
	fmt.Println("  cfrp-detector -i ips.txt -o best_ips.csv -c 100 -s 3")
	fmt.Println("  # 使用自定义测速文件地址")
	fmt.Println("  cfrp-detector -i ips.txt -s 4 -surl domain.com/100MB.bin")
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

	// 【修复4】精简正则判断逻辑：Fields 会自动处理空格和制表符(\t)
	if strings.Contains(s, ":") {
		parts := strings.Split(s, ":")
		ipPart, portPart = parts[0], parts[1]
	} else if strings.Contains(s, ",") {
		parts := strings.Split(s, ",")
		ipPart, portPart = parts[0], parts[1]
	} else if strings.ContainsAny(s, " \t") {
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
		//results = cfrpdetector.FastDetectBatch(libTargets, cfg.Domain, true, cfg.Concurrency)
	} else {
		results = cfrpdetector.AutoDetectBatch(libTargets, cfg.Domain)
		//results = cfrpdetector.AutoFastDetectBatch(libTargets, cfg.Domain, true)

	}

	jobResults := make([]JobResult, 0, len(results))
	for _, r := range results {
		jobResults = append(jobResults, JobResult{
			Target: Target{IP: r.Target.IP, Port: r.Target.Port},
			Result: r.Result,
			Err:    r.Error,
		})
	}

	// 按照延迟从小到大排序 (针对尚未进行测速的初始情况)
	sort.Slice(jobResults, func(i, j int) bool {
		resI := jobResults[i].Result
		resJ := jobResults[j].Result

		if resI == nil || resI.EdgeInfo == nil {
			return false
		}
		if resJ == nil || resJ.EdgeInfo == nil {
			return true
		}

		return resI.EdgeInfo.Latency < resJ.EdgeInfo.Latency
	})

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

		// 如果有下载速度，一并打印
		if res.EdgeInfo.DownloadSpeed > 0 {
			speedKB := float64(res.EdgeInfo.DownloadSpeed) / 1024.0
			fmt.Printf("  - Speed:       %.2f kB/s\n", speedKB)
		}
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

	var records []ExportRecord
	for _, jr := range results {
		records = append(records, buildExportRecord(jr))
	}

	switch ext {
	case ".json":
		return writeJSON(path, records)
	case ".txt":
		return writeTXT(path, records)
	case ".csv":
		fallthrough
	default:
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
	// 【修复2】极端防御：如果底层返回了 nil Result，安全返回
	if res == nil {
		rec.Error = "Internal error: Result object is nil"
		return rec
	}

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

		// 格式化输出: int64 字节 -> kB/s，保留两位小数
		// 【注意】前提是你的 detector.go 中，SpeedTestSingleIP 写入 DownloadSpeed 的是 Bytes/s！
		if res.EdgeInfo.DownloadSpeed > 0 {
			speedKB := res.EdgeInfo.DownloadSpeed
			rec.DownloadSpeed = fmt.Sprintf("%.2fkB/s", speedKB)
		} else {
			rec.DownloadSpeed = "0.00kB/s"
		}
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
		// 如果有错误，输出错误行
		if rec.Error != "" {
			writer.WriteString(fmt.Sprintf("%s:%d | Error: %s\n", rec.IP, rec.Port, rec.Error))
			continue
		}

		// 字段与 CSV 完全对齐，加入 TLS、Country、City、Confidence
		line := fmt.Sprintf("%s:%d | CF: %v | TLS: %v | Usable: %v | Status: %d | Colo: %s | Loc: %s,%s | Latency: %s | Speed: %s | Conf: %s\n",
			rec.IP,
			rec.Port,
			rec.IsCloudflareEdge,
			rec.IsTLS,
			rec.IsUsable,
			rec.StatusCode,
			rec.Colo,
			rec.City,    // 新增
			rec.Country, // 新增
			rec.Latency,
			rec.DownloadSpeed,
			rec.Confidence, // 新增
		)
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

	header := []string{"IP", "Port", "IsCloudflare", "IsTLS", "IsUsable", "StatusCode", "Colo", "Country", "City", "Latency", "DownloadSpeed", "Confidence", "Error"}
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
			rec.DownloadSpeed,
			rec.Confidence,
			rec.Error,
		}
		if err := writer.Write(row); err != nil {
			return err
		}
	}
	return nil
}
