package cfrpdetector

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// CloudflareRanges URLs
const (
	cfIPv4URL      = "https://www.cloudflare.com/ips-v4"
	cfIPv6URL      = "https://www.cloudflare.com/ips-v6"
	cfLocationsURL = "https://raw.githubusercontent.com/Netrvin/cloudflare-colo-list/main/locations.json"
	SpeedTestUrl   = "speed.cloudflare.com/__down?bytes=99999999"
)

var (
	// Exported Global Variables for CIDR ranges
	CFRangesV4 []netip.Prefix
	CFRangesV6 []netip.Prefix

	// 恢复：用于控制常驻服务时的内存定期刷新机制
	cidrUpdateTime time.Time
	cidrMutex      sync.RWMutex

	// Cache for Locations
	locCache      []CFLocation
	locUpdateTime time.Time
	locMutex      sync.RWMutex

	cacheDuration = 24 * time.Hour

	// Shared HTTP client and transport for performance (connection pooling)
	// 这个连接池保留给 fetchOrLoad 使用，因为下载静态文件需要复用连接
	sharedTransport = &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   3 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:          100,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		ForceAttemptHTTP2:     true,
	}

	httpClient = &http.Client{
		Timeout:   3 * time.Second,
		Transport: sharedTransport,
	}
)

// init 在外部程序 (如 main) import 本包时自动执行
func init() {
	// 启动时预热：优先读本地磁盘缓存，如果没有再走网络。
	// 这样保证程序跑起来后的第一次检测就是极速的。
	v4, v6, err := loadCFRanges()
	if err == nil {
		CFRangesV4 = v4
		CFRangesV6 = v6
		cidrUpdateTime = time.Now()
	} else {
		fmt.Fprintf(os.Stderr, "[cfrpdetector] Warning: Initial CIDR load failed: %v\n", err)
	}
}

// Result holds the detection outcome
type Result struct {
	IsCloudflareEdge bool
	IsUsable         bool   // 是否真正能作为你的优选 IP 转发流量
	HTTPStatusCode   int    // 返回的 HTTP 状态码
	IsTLS            bool   // 是否支持 TLS
	Confidence       string // High, Medium, Low
	ConfidenceReason string // Explanation for the confidence level
	Reason           []string
	EdgeInfo         *EdgeInfo
}

// BatchTarget represents a target for batch detection
type BatchTarget struct {
	IP   string
	Port int
}

// BatchResult represents the result of a batch detection task
type BatchResult struct {
	Target BatchTarget
	Result *Result
	Error  error
}

// EdgeInfo holds details about the Cloudflare edge node
type EdgeInfo struct {
	ColoCode      string        // e.g. IAD, HKG
	City          string        // Mapped location name
	Country       string        // Mapped country
	Region        string        // Mapped region
	Latency       time.Duration // TCP connect latency
	DownloadSpeed float64       // Download speed in MB/s
}

// CFLocation represents the structure of Cloudflare's locations.json
type CFLocation struct {
	IATA   string  `json:"iata"`
	Lat    float64 `json:"lat"`
	Lon    float64 `json:"lon"`
	City   string  `json:"city"`
	Region string  `json:"region"`
	CCA2   string  `json:"cca2"` // JSON uses "cca2", not "country"
}

// Detect orchestrates the detection logic
func Detect(ip string, port int, domain string) (*Result, error) {
	res := &Result{
		IsCloudflareEdge: false,
		IsUsable:         false,
		Reason:           []string{},
	}

	// 1. Check if IP is in Cloudflare CIDR ranges (Parallelized)
	inRange, err := IsCloudflareIP(ip)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Warning: failed to check IP range: %v\n", err)
	}

	cfTraits := 0
	if inRange {
		res.IsCloudflareEdge = true
		res.Reason = append(res.Reason, "IP is within official Cloudflare CIDR ranges")
		cfTraits++
	}

	// 2. Probe Protocol Support
	probeHost := domain
	if probeHost == "" {
		probeHost = "www.cloudflare.com" // Default SNI/Host for probing
	}

	// Try TLS Handshake and remember the working SNI
	workingSNI, tlsState, isTLS := probeTLSConcurrent(ip, port, domain)
	res.IsTLS = isTLS

	protocol := "http"
	effectiveHost := probeHost
	if isTLS {
		protocol = "https"
		effectiveHost = workingSNI
		// Extract TLS details from the state we already captured
		if tlsState != nil && len(tlsState.PeerCertificates) > 0 {
			cert := tlsState.PeerCertificates[0]
			tlsIsCF := false
			if len(cert.Issuer.Organization) > 0 &&
				strings.Contains(strings.ToLower(cert.Issuer.Organization[0]), "cloudflare") {
				res.Reason = append(res.Reason, "TLS Certificate Issuer is Cloudflare")
				tlsIsCF = true
			}
			if strings.Contains(strings.ToLower(cert.Subject.CommonName), "cloudflare") {
				res.Reason = append(res.Reason, "TLS Certificate Subject CommonName contains cloudflare")
				tlsIsCF = true
			}
			if tlsIsCF {
				cfTraits++
			}
		}
	}

	// 3. Probe HTTP Application Layer
	// Reuse the working SNI/Protocol to avoid redundant retries
	isHTTP, httpReasons, statusCode := ProbeHTTP(ip, port, protocol, effectiveHost)
	res.HTTPStatusCode = statusCode
	if isHTTP {
		cfTraits++
		res.Reason = append(res.Reason, fmt.Sprintf("Service detected on %s", strings.ToUpper(protocol)))
		res.Reason = append(res.Reason, httpReasons...)
	}

	// 核心逻辑判断：是否可用 (200~399 视为可用)
	// 注意：这里的日志不再计入 cfTraits，避免误判
	if statusCode >= 200 && statusCode < 400 {
		res.IsUsable = true
		if domain != "" && effectiveHost == domain {
			res.Reason = append(res.Reason, fmt.Sprintf("✅ 成功使用你的域名 SNI/Host 穿透并获得响应 (Status: %d)", statusCode))
		} else {
			res.Reason = append(res.Reason, fmt.Sprintf("✅ 成功通过域名 (%s) 获得响应 (Status: %d)", effectiveHost, statusCode))
		}
	} else if statusCode > 0 {
		res.IsUsable = false
		if domain != "" && effectiveHost == domain {
			res.Reason = append(res.Reason, fmt.Sprintf("❌ 域名请求被拒绝或后端异常 (Status: %d). 这通常是因为严格的 SNI 路由或反代黑名单。", statusCode))
		} else {
			res.Reason = append(res.Reason, fmt.Sprintf("❌ 域名 (%s) 请求返回异常 (Status: %d)", effectiveHost, statusCode))
		}
	}

	// Determine overall confidence
	if inRange {
		if cfTraits > 1 {
			res.Confidence = "High"
			res.ConfidenceReason = "IP belongs to Cloudflare AND exhibits application-level traits (TLS/HTTP)"
		} else {
			res.Confidence = "Medium"
			res.ConfidenceReason = "IP belongs to Cloudflare, but no active service traits detected"
		}
	} else {
		if cfTraits > 0 {
			res.IsCloudflareEdge = true
			res.Confidence = "Low"
			res.ConfidenceReason = "IP NOT in official ranges, but exhibits strong Cloudflare traits (Proxy/SaaS IP)"
			res.Reason = append(res.Reason, "IP NOT in official ranges, but behaves like Cloudflare")
		} else {
			res.IsCloudflareEdge = false
			res.Confidence = "None"
			res.ConfidenceReason = "IP is not in Cloudflare ranges and shows no Cloudflare traits"
		}
	}

	// 4. Fetch Edge Info (Reuse working protocol and host)
	if res.IsCloudflareEdge {
		edgeInfo := FetchEdgeInfo(ip, port, res.IsTLS, effectiveHost)
		if edgeInfo != nil {
			res.EdgeInfo = edgeInfo
		}
	}

	return res, nil
}

// DetectBatch performs detection on multiple targets concurrently
func DetectBatch(targets []BatchTarget, domain string, concurrency int) []BatchResult {
	if concurrency <= 0 {
		concurrency = 10
	}
	if concurrency > len(targets) {
		concurrency = len(targets)
	}

	jobs := make(chan BatchTarget, len(targets))
	results := make(chan BatchResult, len(targets))
	var wg sync.WaitGroup

	// Start workers
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for target := range jobs {
				res, err := Detect(target.IP, target.Port, domain)
				results <- BatchResult{
					Target: target,
					Result: res,
					Error:  err,
				}
			}
		}()
	}

	// Push jobs
	for _, t := range targets {
		jobs <- t
	}
	close(jobs)

	// Collector
	go func() {
		wg.Wait()
		close(results)
	}()

	// 优化：预分配切片容量，减少底层扩容带来的内存抖动
	finalResults := make([]BatchResult, 0, len(targets))
	for r := range results {
		finalResults = append(finalResults, r)
	}

	return finalResults
}

// AutoDetectBatch 自动计算合适的并发数执行多目标检测
// 算法：根据任务数量自适应调节，保障检测速度并防止触发 OS 句柄限制，最大线程数限制在 256
func AutoDetectBatch(targets []BatchTarget, domain string) []BatchResult {
	total := len(targets)
	if total == 0 {
		return []BatchResult{}
	}

	// 根据目标数量动态分配并发数，假设每个协程大约处理 5 个任务较为平滑
	concurrency := total / 5

	// 设置下限：即使目标很少，也至少保持 10 并发的基础窗口（实际会被下面限制为 total）
	if concurrency < 10 {
		concurrency = 10
	}

	// 设置上限：最大不超过 256
	if concurrency > 256 {
		concurrency = 256
	}

	// 如果计算出的并发数依然大于总任务数，直接等同于任务数
	if concurrency > total {
		concurrency = total
	}
	if len(targets) > 1 {
		fmt.Printf("🚀 Detecting %d targets with concurrency %d...\n", len(targets), concurrency)
	}
	return DetectBatch(targets, domain, concurrency)
}

// AutoDetectBatchSimple 是提供给直接传入 IP:Port 字符串切片的一个便利方法
func AutoDetectBatchSimple(ipPorts []string, defaultPort int, domain string) []BatchResult {
	var targets []BatchTarget
	for _, ipPort := range ipPorts {
		ip := ipPort
		port := defaultPort

		// 简单解析可选的自定义端口 (例如 "1.1.1.1:443")
		if strings.Contains(ipPort, ":") {
			parsedIP, parsedPort, err := net.SplitHostPort(ipPort)
			if err == nil {
				ip = parsedIP
				fmt.Sscanf(parsedPort, "%d", &port)
			}
		}

		targets = append(targets, BatchTarget{
			IP:   ip,
			Port: port,
		})
	}

	return AutoDetectBatch(targets, domain)
}

type tlsResult struct {
	sni   string
	state *tls.ConnectionState
	err   error
}

// probeTLSConcurrent tries multiple SNIs in parallel and returns the first success
func probeTLSConcurrent(ip string, port int, domain string) (string, *tls.ConnectionState, bool) {
	snis := []string{""}
	if domain != "" {
		snis = append([]string{domain}, snis...)
	}
	if domain != "www.cloudflare.com" {
		snis = append(snis, "www.cloudflare.com")
	}

	resultChan := make(chan tlsResult, len(snis))
	done := make(chan struct{})
	defer close(done)

	for _, sni := range snis {
		go func(s string) {
			state, err := IsTLSPortDetailed(ip, port, s, done)
			select {
			case resultChan <- tlsResult{s, state, err}:
			case <-done:
			}
		}(sni)
	}

	successCount := 0
	for i := 0; i < len(snis); i++ {
		res := <-resultChan
		if res.err == nil {
			return res.sni, res.state, true
		}
		successCount++
	}

	return "", nil, false
}

// IsTLSPortDetailed performs a single TLS handshake and returns the connection state
func IsTLSPortDetailed(ip string, port int, sni string, done chan struct{}) (*tls.ConnectionState, error) {
	conf := &tls.Config{
		InsecureSkipVerify: true,
		ServerName:         sni,
	}
	dialer := &net.Dialer{Timeout: 2 * time.Second}

	// Use a goroutine to allow cancellation via 'done' channel
	type connRes struct {
		conn net.Conn
		err  error
	}
	c := make(chan connRes, 1)
	go func() {
		conn, err := tls.DialWithDialer(dialer, "tcp", fmt.Sprintf("%s:%d", ip, port), conf)

		// 优化：修复 Goroutine 泄露与文件句柄泄露。
		// 如果 done channel 被关闭，必须手动关闭刚刚建立的 conn，否则会打爆系统的 FD 限制。
		select {
		case c <- connRes{conn, err}:
		case <-done:
			if err == nil && conn != nil {
				conn.Close()
			}
		}
	}()

	select {
	case <-done:
		return nil, fmt.Errorf("cancelled")
	case res := <-c:
		if res.err != nil {
			return nil, res.err
		}
		defer res.conn.Close()
		state := res.conn.(*tls.Conn).ConnectionState()
		return &state, nil
	}
}

// FetchEdgeInfo fetches the Cloudflare edge information for a given IP and port
func FetchEdgeInfo(ip string, port int, isTLS bool, hostHeader string) *EdgeInfo {
	info := &EdgeInfo{}

	doFetch := func(currentHost string) error {
		protocol := "http"

		// 优化：针对单次探测任务构建轻量级的、无 Keep-Alive 的连接
		// 抛弃 sharedTransport.Clone() 防止严重 GC 开销和无意义的连接池驻留
		transport := &http.Transport{
			DialContext: (&net.Dialer{
				Timeout: 3 * time.Second,
			}).DialContext,
			TLSHandshakeTimeout: 3 * time.Second,
			DisableKeepAlives:   true, // 打完就跑，不保留连接池
		}

		if isTLS {
			protocol = "https"
			transport.TLSClientConfig = &tls.Config{
				InsecureSkipVerify: true,
				ServerName:         currentHost,
			}
		}

		client := &http.Client{
			Timeout:   3 * time.Second,
			Transport: transport,
		}

		url := fmt.Sprintf("%s://%s:%d/cdn-cgi/trace", protocol, ip, port)

		req, _ := http.NewRequest("GET", url, nil)
		if currentHost != "" {
			req.Host = currentHost
		}
		req.Header.Set("User-Agent", "Mozilla/5.0")

		var connectStart time.Time
		trace := &httptrace.ClientTrace{
			ConnectStart: func(network, addr string) { connectStart = time.Now() },
			ConnectDone: func(network, addr string, err error) {
				if err == nil {
					info.Latency = time.Since(connectStart)
				}
			},
		}
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))

		resp, err := client.Do(req)
		if err == nil {
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			lines := strings.Split(string(body), "\n")
			for _, line := range lines {
				if strings.HasPrefix(line, "colo=") {
					info.ColoCode = strings.TrimPrefix(line, "colo=")
					return nil
				}
			}
		}
		return fmt.Errorf("fetch failed")
	}

	// Proactively load locations if it's a CF node to ensure data is fresh
	_, _ = getCFLocations()

	err := doFetch(hostHeader)
	if err != nil && hostHeader != "www.cloudflare.com" {
		_ = doFetch("www.cloudflare.com")
	}

	if info.ColoCode != "" {
		locs, err := getCFLocations()
		if err == nil {
			for _, loc := range locs {
				if strings.EqualFold(loc.IATA, info.ColoCode) {
					info.City = loc.City
					info.Region = loc.Region
					info.Country = loc.CCA2
					break
				}
			}
		}
	}

	if info.ColoCode == "" && info.Latency == 0 {
		return nil
	}
	return info
}

func getCFLocations() ([]CFLocation, error) {
	locMutex.RLock()
	if !locUpdateTime.IsZero() && time.Since(locUpdateTime) < cacheDuration {
		cached := locCache
		locMutex.RUnlock()
		return cached, nil
	}
	locMutex.RUnlock()

	locMutex.Lock()
	defer locMutex.Unlock()

	if !locUpdateTime.IsZero() && time.Since(locUpdateTime) < cacheDuration {
		return locCache, nil
	}

	locs, err := loadCFLocations()
	if err != nil {
		return nil, err
	}

	locCache = locs
	locUpdateTime = time.Now()
	return locs, nil
}

func loadCFLocations() ([]CFLocation, error) {
	// Disk cache max age: 3 days
	data, err := fetchOrLoad(cfLocationsURL, "locations", ".json", 3*24*time.Hour)
	if err != nil {
		return nil, err
	}

	var locs []CFLocation
	if err := json.Unmarshal(data, &locs); err != nil {
		return nil, err
	}
	return locs, nil
}

// IsTLSPort is deprecated, use probeTLSConcurrent instead or rely on Detect logic
func IsTLSPort(ip string, port int, domain string) bool {
	_, _, ok := probeTLSConcurrent(ip, port, domain)
	return ok
}

// IsCloudflareIP checks if the given IP address is within Cloudflare's official CIDR ranges
func IsCloudflareIP(ipStr string) (bool, error) {
	ip, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false, fmt.Errorf("invalid IP: %v", err)
	}

	// 调用 getCFRanges，利用 RWMutex 安全读取，并且会在过期时自动刷新
	v4Ranges, v6Ranges, err := getCFRanges()
	if err != nil {
		return false, err
	}

	if ip.Is4() {
		for _, prefix := range v4Ranges {
			if prefix.Contains(ip) {
				return true, nil
			}
		}
	} else if ip.Is6() {
		for _, prefix := range v6Ranges {
			if prefix.Contains(ip) {
				return true, nil
			}
		}
	}
	return false, nil
}

func fetchOrLoad(url, prefix, ext string, maxAge time.Duration) ([]byte, error) {
	if err := os.MkdirAll("cfrpdata", 0755); err != nil {
		return nil, fmt.Errorf("mkdir cfrpdata: %w", err)
	}
	files, err := os.ReadDir("cfrpdata")
	var latestFile string
	var latestTime time.Time

	if err == nil {
		for _, file := range files {
			name := file.Name()
			if strings.HasPrefix(name, prefix+"-") && strings.HasSuffix(name, ext) {
				datePart := strings.TrimSuffix(strings.TrimPrefix(name, prefix+"-"), ext)
				fileDate, err := time.Parse("2006-01-02", datePart)
				if err == nil {
					if fileDate.After(latestTime) {
						latestTime = fileDate
						latestFile = name
					}
				}
			}
		}
	}

	if latestFile != "" && time.Since(latestTime) < maxAge {
		data, err := os.ReadFile(filepath.Join("cfrpdata", latestFile))
		if err == nil {
			return data, nil
		}
	}

	resp, err := httpClient.Get(url)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch %s: status %d", url, resp.StatusCode)
	}

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read body %s: %w", url, err)
	}

	today := time.Now().Format("2006-01-02")
	newFilename := fmt.Sprintf("%s-%s%s", prefix, today, ext)
	if err := os.WriteFile(filepath.Join("cfrpdata", newFilename), data, 0644); err != nil {
		// Log error but don't fail, we have the data in memory
		fmt.Fprintf(os.Stderr, "Warning: failed to save cache file %s: %v\n", newFilename, err)
	}

	// Cleanup old files
	if files, err := os.ReadDir("cfrpdata"); err == nil {
		for _, file := range files {
			name := file.Name()
			if name != newFilename && strings.HasPrefix(name, prefix+"-") && strings.HasSuffix(name, ext) {
				_ = os.Remove(filepath.Join("cfrpdata", name))
			}
		}
	}
	return data, nil
}

func getCFRanges() ([]netip.Prefix, []netip.Prefix, error) {
	// 这里恢复了你的懒加载和内存过期控制机制
	cidrMutex.RLock()
	if !cidrUpdateTime.IsZero() && time.Since(cidrUpdateTime) < cacheDuration {
		v4 := CFRangesV4
		v6 := CFRangesV6
		cidrMutex.RUnlock()
		return v4, v6, nil
	}
	cidrMutex.RUnlock()

	cidrMutex.Lock()
	defer cidrMutex.Unlock()

	// Double check
	if !cidrUpdateTime.IsZero() && time.Since(cidrUpdateTime) < cacheDuration {
		return CFRangesV4, CFRangesV6, nil
	}

	v4Prefixes, v6Prefixes, err := loadCFRanges()
	if err != nil {
		return nil, nil, err
	}

	CFRangesV4 = v4Prefixes
	CFRangesV6 = v6Prefixes
	cidrUpdateTime = time.Now()
	return v4Prefixes, v6Prefixes, nil
}

func loadCFRanges() ([]netip.Prefix, []netip.Prefix, error) {
	var v4Prefixes []netip.Prefix
	var v6Prefixes []netip.Prefix
	var mu sync.Mutex
	var wg sync.WaitGroup

	urls := []struct {
		url    string
		prefix string
		isV6   bool
	}{
		{cfIPv4URL, "ips-v4", false},
		{cfIPv6URL, "ips-v6", true},
	}

	errChan := make(chan error, len(urls))

	for _, u := range urls {
		wg.Add(1)
		go func(u struct {
			url    string
			prefix string
			isV6   bool
		}) {
			defer wg.Done()
			data, err := fetchOrLoad(u.url, u.prefix, ".txt", 7*24*time.Hour)
			if err != nil {
				errChan <- err
				return
			}
			lines := strings.Split(string(data), "\n")
			var localPrefixes []netip.Prefix
			for _, ln := range lines {
				ln = strings.TrimSpace(ln)
				if ln == "" {
					continue
				}
				p, err := netip.ParsePrefix(ln)
				if err == nil {
					localPrefixes = append(localPrefixes, p)
				}
			}
			mu.Lock()
			if u.isV6 {
				v6Prefixes = append(v6Prefixes, localPrefixes...)
			} else {
				v4Prefixes = append(v4Prefixes, localPrefixes...)
			}
			mu.Unlock()
		}(u)
	}

	wg.Wait()
	close(errChan)

	if len(v4Prefixes) == 0 && len(v6Prefixes) == 0 {
		if err, ok := <-errChan; ok {
			return nil, nil, err
		}
		return nil, nil, fmt.Errorf("empty cidr list")
	}
	return v4Prefixes, v6Prefixes, nil
}

// ProbeHTTP probes the target IP and port using the given protocol and domain SNI/Host
func ProbeHTTP(ip string, port int, protocol string, domain string) (bool, []string, int) {
	var reasons []string
	url := fmt.Sprintf("%s://%s:%d", protocol, ip, port)

	// 优化：针对单次探测任务构建轻量级的、无 Keep-Alive 的连接
	// 抛弃 sharedTransport.Clone() 防止严重 GC 开销和无意义的连接池驻留
	transport := &http.Transport{
		DialContext: (&net.Dialer{
			Timeout: 3 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout: 3 * time.Second,
		DisableKeepAlives:   true, // 打完就跑，不保留连接池
	}

	if protocol == "https" {
		transport.TLSClientConfig = &tls.Config{
			InsecureSkipVerify: true,
			ServerName:         domain,
		}
	}

	client := &http.Client{
		Timeout:   3 * time.Second,
		Transport: transport,
	}

	req, _ := http.NewRequest("GET", url, nil)
	if domain != "" {
		req.Host = domain // 【关键】注入 HTTP Host Header
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; CFRP-Detector/2.0)")

	resp, err := client.Do(req)
	if err != nil {
		// Even if error, return the code 0 and reasons collected so far
		return false, nil, 0
	}
	defer resp.Body.Close()

	hasTraits := false
	if strings.Contains(strings.ToLower(resp.Header.Get("Server")), "cloudflare") {
		reasons = append(reasons, "HTTP Server header contains 'cloudflare'")
		hasTraits = true
	}
	if resp.Header.Get("CF-RAY") != "" {
		reasons = append(reasons, "HTTP response has CF-RAY header")
		hasTraits = true
	}

	return hasTraits, reasons, resp.StatusCode
}

// ProbeTLS probes the target IP and port for TLS certificate details
func ProbeTLS(ip string, port int, domain string) (bool, []string) {
	var reasons []string

	conf := &tls.Config{InsecureSkipVerify: true}
	if domain != "" {
		conf.ServerName = domain // 【关键】注入 SNI
	}

	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", fmt.Sprintf("%s:%d", ip, port), conf)
	if err != nil {
		return false, nil
	}
	defer conn.Close()

	state := conn.ConnectionState()
	if len(state.PeerCertificates) > 0 {
		cert := state.PeerCertificates[0]

		if len(cert.Issuer.Organization) > 0 &&
			strings.Contains(strings.ToLower(cert.Issuer.Organization[0]), "cloudflare") {
			reasons = append(reasons, "TLS Certificate Issuer is Cloudflare")
		}

		if strings.Contains(strings.ToLower(cert.Subject.CommonName), "cloudflare") {
			reasons = append(reasons, "TLS Certificate Subject CommonName contains cloudflare")
		}
	}

	return len(reasons) > 0, reasons
}

// SpeedTestSingleIP 针对单个 IP 进行多线程并发测速
// 参数:
//   - ip: 目标 IP 地址
//   - port: 目标端口
//   - targetURL: 测速文件地址 (例如: "speed.cloudflare.com/__down?bytes=99999999")
//   - threads: 并发下载线程数 (压榨单 IP 带宽)
//   - isTLS: 是否启用 TLS (对应 HTTPS)
//
// 返回值:
//   - float64: 下载速度，单位 kB/s
func SpeedTestSingleIP(ip string, port int, targetURL string, threads int, isTLS bool) float64 {
	// 1. 规范化 URL 协议头
	if !strings.HasPrefix(targetURL, "http://") && !strings.HasPrefix(targetURL, "https://") {
		if isTLS {
			targetURL = "https://" + targetURL
		} else {
			targetURL = "http://" + targetURL
		}
	}

	// 2. 构造强制指向指定 IP 的 Transport
	targetAddr := net.JoinHostPort(ip, strconv.Itoa(port))
	dialer := &net.Dialer{Timeout: 3 * time.Second}

	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			// 忽略系统 DNS 解析，强行 Dial 我们传入的 IP:Port
			return dialer.DialContext(ctx, "tcp", targetAddr)
		},
		DisableKeepAlives: true, // 测速完毕后立刻释放连接
	}

	if isTLS {
		// 跳过证书域名校验，因为直接连 CDN 的 IP 经常会出现证书域名不匹配的问题
		transport.TLSClientConfig = &tls.Config{
			InsecureSkipVerify: true,
		}
	}

	// 3. 构建 HTTP 客户端，限制最大测速时间为 5 秒
	client := &http.Client{
		Transport: transport,
		Timeout:   5 * time.Second,
	}

	var wg sync.WaitGroup
	var totalBytes atomic.Int64 // 使用原子计数器防止多线程数据竞争

	startTime := time.Now()

	// 4. 发起多线程并发下载
	for i := 0; i < threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()

			// 每个线程都需要独立的 Request 对象
			req, err := http.NewRequest(http.MethodGet, targetURL, nil)
			if err != nil {
				return
			}
			req.Header.Set("User-Agent", "Mozilla/5.0")
			req.Close = true

			resp, err := client.Do(req)
			if err != nil {
				return
			}
			defer resp.Body.Close()

			// 分块读取并统计流量
			buf := make([]byte, 32*1024) // 32KB 缓冲区
			for {
				n, err := resp.Body.Read(buf)
				if n > 0 {
					totalBytes.Add(int64(n)) // 累加下载的字节数
				}
				if err != nil {
					break // 读取完毕或发生超时/错误
				}
			}
		}()
	}

	// 等待所有线程执行完毕（或因 Timeout 超时退出）
	wg.Wait()
	duration := time.Since(startTime).Seconds()

	if duration == 0 {
		return 0
	}

	// 5. 计算最终速度 (转换为 kB/s)
	speedBytesPerSec := float64(totalBytes.Load()) / duration
	speedMBPerSec := speedBytesPerSec / 1024
	return speedMBPerSec
}

// AutoBatchSpeedTestKept 针对检测通过的节点进行自适应并发测速 (全量保留输入节点版本)
// 参数:
//   - results: 上一步探测阶段返回的全量 BatchResult 列表
//   - targetURL: 测速文件地址
//   - threadsPerIP: 压榨单 IP 带宽的内部线程数
//   - isTLS: 是否启用 TLS
//
// 返回值:
//   - 返回与输入等长的列表，有效节点更新了下载速度，最后统一按照 速度降序->延迟升序 进行排序
func AutoBatchSpeedTestKept(results []BatchResult, targetURL string, threadsPerIP int, isTLS bool) []BatchResult {
	// 为了不破坏外部传入的原切片顺序（良好习惯），我们先深拷贝一份
	finalResults := make([]BatchResult, len(results))
	copy(finalResults, results)

	// 1. 过滤：寻找需要测速的有效节点，记录它们在切片中的真实索引 (Index)
	var validIndices []int
	for i, r := range finalResults {
		if r.Error == nil && r.Result != nil && r.Result.IsUsable && r.Result.IsCloudflareEdge {
			if r.Result.IsTLS == isTLS {
				validIndices = append(validIndices, i)
			}
		}
	}

	totalValid := len(validIndices)
	if totalValid > 0 {
		// 2. 测速专用的自适应并发算法
		concurrency := totalValid / 3
		if concurrency < 2 {
			concurrency = 2
		}
		if concurrency > 8 {
			concurrency = 8
		}
		if concurrency > totalValid {
			concurrency = totalValid
		}

		fmt.Printf("🚀 开始测速: 共有 %d 个可用节点，启动 %d 个测速并发队列 (每个 IP %d 线程)...\n", totalValid, concurrency, threadsPerIP)

		// 声明内部任务体，携带索引值
		type job struct {
			index  int
			target BatchTarget
		}
		jobs := make(chan job, totalValid)
		var wg sync.WaitGroup
		var count atomic.Int32

		// 3. 启动 Worker Pool
		for i := 0; i < concurrency; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := range jobs {
					// 执行单 IP 测速
					speed := SpeedTestSingleIP(j.target.IP, j.target.Port, targetURL, threadsPerIP, isTLS)

					// 利用传入的唯一 Index，安全地原地更新原切片的数据
					res := finalResults[j.index].Result
					if res.EdgeInfo == nil {
						res.EdgeInfo = &EdgeInfo{ColoCode: "未知"}
					}
					res.EdgeInfo.DownloadSpeed = speed

					// 打印进度
					c := count.Add(1)
					fmt.Printf("\r⏳ 测速进度: %d / %d", c, totalValid)
				}
			}()
		}

		// 4. 下发任务
		for _, idx := range validIndices {
			jobs <- job{
				index:  idx,
				target: finalResults[idx].Target,
			}
		}
		close(jobs)

		// 等待全部测速完毕
		wg.Wait()
		fmt.Println("\n✅ 测速完成!")

	} else {
		fmt.Println("⚠️ 没有找到可用的节点进行测速，直接按延迟排序原数据。")
	}

	// 5. 综合智能排序 (全量节点排序：速度大的在前，没速度的看延迟，死节点垫底)
	sort.Slice(finalResults, func(i, j int) bool {
		resI := finalResults[i].Result
		resJ := finalResults[j].Result

		var speedI, speedJ float64
		var latI, latJ int64 = 99999999, 99999999

		if resI != nil && resI.EdgeInfo != nil {
			speedI = resI.EdgeInfo.DownloadSpeed
			if resI.EdgeInfo.Latency > 0 {
				latI = int64(resI.EdgeInfo.Latency)
			}
		}
		if resJ != nil && resJ.EdgeInfo != nil {
			speedJ = resJ.EdgeInfo.DownloadSpeed
			if resJ.EdgeInfo.Latency > 0 {
				latJ = int64(resJ.EdgeInfo.Latency)
			}
		}

		// 优先级 A: 如果两个都有速度，按下载速度降序 (越快越靠前)
		if speedI > 0 && speedJ > 0 {
			return speedI > speedJ
		}

		// 优先级 B: 只有一个有速度，有速度的无条件排在前面
		if speedI > 0 && speedJ <= 0 {
			return true
		}
		if speedI <= 0 && speedJ > 0 {
			return false
		}

		// 优先级 C: 两个都没有速度 (或者都是没被测速的节点)，按探测延迟升序 (越低越靠前)
		return latI < latJ
	})

	return finalResults
}

// AutoBatchSpeedTest 针对检测通过的节点进行自适应并发测速,只会得到CF节点的下载速度
// 参数:
//   - results: 上一步探测阶段返回的 BatchResult 列表
//   - targetURL: 测速文件地址
//   - threadsPerIP: 压榨单 IP 带宽的内部线程数 (建议 3-5)
//   - isTLS: 是否启用 TLS
func AutoBatchSpeedTest(results []BatchResult, targetURL string, threadsPerIP int, isTLS bool) []BatchResult {
	// 1. 过滤：只对 "成功且可用" 的节点进行测速，剔除死节点
	var validTargets []BatchResult
	for _, r := range results {
		if r.Error == nil && r.Result != nil && r.Result.IsUsable && r.Result.IsCloudflareEdge {
			if r.Result.IsTLS == isTLS {
				validTargets = append(validTargets, r)
			}
		}
	}

	total := len(validTargets)
	if total == 0 {
		return validTargets
	}

	// 2. 测速专用的自适应并发算法
	concurrency := total / 3
	if concurrency < 2 {
		concurrency = 2
	}
	if concurrency > 8 {
		concurrency = 8
	}
	if concurrency > total {
		concurrency = total
	}

	fmt.Printf("🚀 开始测速: 共有 %d 个可用节点，启动 %d 个测速并发队列 (每个 IP %d 线程)...\n", total, concurrency, threadsPerIP)

	jobs := make(chan BatchResult, total)
	resChan := make(chan BatchResult, total) // 容量等于总数，不会阻塞
	var wg sync.WaitGroup

	// 3. 启动 Worker Pool
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobs {
				speed := SpeedTestSingleIP(job.Target.IP, job.Target.Port, targetURL, threadsPerIP, isTLS)

				if job.Result.EdgeInfo == nil {
					job.Result.EdgeInfo = &EdgeInfo{ColoCode: "未知"}
				}
				job.Result.EdgeInfo.DownloadSpeed = speed

				resChan <- job
			}
		}()
	}

	// 4. 下发任务并关闭 jobs Channel
	for _, t := range validTargets {
		jobs <- t
	}
	close(jobs)

	// 5. 在主 Goroutine 中安全地收集结果并打印进度
	var finalResults []BatchResult
	for i := 1; i <= total; i++ {
		// 因为 resChan 容量足够，这里直接阻塞等待每个结果返回
		finalResults = append(finalResults, <-resChan)
		fmt.Printf("\r⏳ 测速进度: %d / %d", i, total)
	}

	// 6. 等待所有 Worker 安全退出 (收尾工作)
	wg.Wait()
	fmt.Println("\n✅ 测速完成!")

	// 7. 自动按速度降序排序
	sort.Slice(finalResults, func(i, j int) bool {
		return finalResults[i].Result.EdgeInfo.DownloadSpeed > finalResults[j].Result.EdgeInfo.DownloadSpeed
	})

	return finalResults
}

// -----------------------------------------------------------------------------
// 1. 手动指定并发的 BatchSpeedTest
// -----------------------------------------------------------------------------

// BatchSpeedTest 针对检测通过的节点进行测速 (手动指定测速并发队列数)
// 参数:
//   - results: 上一步探测阶段返回的 BatchResult 列表
//   - targetURL: 测速文件地址
//   - concurrency: 同时测速的 IP 数量 (即测速 Worker 数量)
//   - threadsPerIP: 压榨单 IP 带宽的内部线程数
//   - isTLS: 是否启用 TLS
func BatchSpeedTest(results []BatchResult, targetURL string, concurrency int, threadsPerIP int, isTLS bool) []BatchResult {
	var validTargets []BatchResult
	for _, r := range results {
		if r.Error == nil && r.Result != nil && r.Result.IsUsable && r.Result.IsCloudflareEdge {
			if r.Result.IsTLS == isTLS {
				validTargets = append(validTargets, r)
			}
		}
	}

	total := len(validTargets)
	if total == 0 {
		return validTargets
	}

	if concurrency <= 0 {
		concurrency = 1
	}
	if concurrency > total {
		concurrency = total
	}

	fmt.Printf("🚀 开始测速: 共有 %d 个可用节点，启动 %d 个测速并发队列 (每个 IP %d 线程)...\n", total, concurrency, threadsPerIP)

	jobs := make(chan BatchResult, total)
	resChan := make(chan BatchResult, total)
	var wg sync.WaitGroup

	// 启动 Worker Pool
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobs {
				speed := SpeedTestSingleIP(job.Target.IP, job.Target.Port, targetURL, threadsPerIP, isTLS)

				if job.Result.EdgeInfo == nil {
					job.Result.EdgeInfo = &EdgeInfo{ColoCode: "未知"}
				}
				job.Result.EdgeInfo.DownloadSpeed = speed

				resChan <- job
			}
		}()
	}

	// 下发任务
	for _, t := range validTargets {
		jobs <- t
	}
	close(jobs)

	// 主 Goroutine 单线程收集结果，安全打印进度
	var finalResults []BatchResult
	for i := 1; i <= total; i++ {
		finalResults = append(finalResults, <-resChan)
		fmt.Printf("\r⏳ 测速进度: %d / %d", i, total)
	}

	wg.Wait()
	fmt.Println("\n✅ 测速完成!")

	sort.Slice(finalResults, func(i, j int) bool {
		return finalResults[i].Result.EdgeInfo.DownloadSpeed > finalResults[j].Result.EdgeInfo.DownloadSpeed
	})

	return finalResults
}

// -----------------------------------------------------------------------------
// 2. 简易版本的批量测速 (不需要前置探测，拿到 IP 直接测)
// -----------------------------------------------------------------------------

// SimpleSpeedResult 简易测速结果
type SimpleSpeedResult struct {
	IP            string
	Port          int
	DownloadSpeed float64
}

// BatchSpeedTestSimple 提供直接传入 IP:Port 字符串切片进行暴力测速的功能
// (注意：此方法会跳过 CF 节点判断和可用性探测，直接开测)
func BatchSpeedTestSimple(ipPorts []string, defaultPort int, targetURL string, concurrency int, threadsPerIP int, isTLS bool) []SimpleSpeedResult {
	total := len(ipPorts)
	if total == 0 {
		return []SimpleSpeedResult{}
	}

	if concurrency <= 0 {
		concurrency = 1
	}
	if concurrency > total {
		concurrency = total
	}

	fmt.Printf("🚀 开始简易批量测速: 共有 %d 个目标，启动 %d 个测速并发队列 (每个 IP %d 线程)...\n", total, concurrency, threadsPerIP)

	type job struct {
		ip   string
		port int
	}

	jobs := make(chan job, total)
	resChan := make(chan SimpleSpeedResult, total)
	var wg sync.WaitGroup

	// 启动 Worker Pool
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				speed := SpeedTestSingleIP(j.ip, j.port, targetURL, threadsPerIP, isTLS)
				resChan <- SimpleSpeedResult{
					IP:            j.ip,
					Port:          j.port,
					DownloadSpeed: speed,
				}
			}
		}()
	}

	// 下发任务
	for _, ipStr := range ipPorts {
		ip := ipStr
		port := defaultPort
		if strings.Contains(ipStr, ":") {
			parsedIP, parsedPortStr, err := net.SplitHostPort(ipStr)
			if err == nil {
				ip = parsedIP
				if p, err := strconv.Atoi(parsedPortStr); err == nil {
					port = p
				}
			}
		}
		jobs <- job{ip: ip, port: port}
	}
	close(jobs)

	// 收集结果并打印进度
	var finalResults []SimpleSpeedResult
	for i := 1; i <= total; i++ {
		finalResults = append(finalResults, <-resChan)
		fmt.Printf("\r⏳ 测速进度: %d / %d", i, total)
	}

	wg.Wait()
	fmt.Println("\n✅ 测速完成!")

	sort.Slice(finalResults, func(i, j int) bool {
		return finalResults[i].DownloadSpeed > finalResults[j].DownloadSpeed
	})

	return finalResults
}
