package cfrpdetector

import (
	"fmt"
	"testing"
)

//import (
//	"crypto/tls"
//	"encoding/json"
//	"fmt"
//	"io"
//	"net"
//	"net/http"
//	"net/http/httptrace"
//	"net/netip"
//	"os"
//	"path/filepath"
//	"strings"
//	"sync"
//	"time"
//)
//
//// CloudflareRanges URLs
//const (
//	cfIPv4URL      = "https://www.cloudflare.com/ips-v4"
//	cfIPv6URL      = "https://www.cloudflare.com/ips-v6"
//	cfLocationsURL = "https://raw.githubusercontent.com/Netrvin/cloudflare-colo-list/main/locations.json"
//)
//
//var (
//	// Exported Global Variables for CIDR ranges
//	CFRangesV4 []netip.Prefix
//	CFRangesV6 []netip.Prefix
//
//	// 恢复：用于控制常驻服务时的内存定期刷新机制
//	cidrUpdateTime time.Time
//	cidrMutex      sync.RWMutex
//
//	// Cache for Locations
//	locCache      []CFLocation
//	locUpdateTime time.Time
//	locMutex      sync.RWMutex
//
//	cacheDuration = 24 * time.Hour
//
//	// Shared HTTP client and transport for performance (connection pooling)
//	sharedTransport = &http.Transport{
//		Proxy: http.ProxyFromEnvironment,
//		DialContext: (&net.Dialer{
//			Timeout:   3 * time.Second,
//			KeepAlive: 30 * time.Second,
//		}).DialContext,
//		MaxIdleConns:          100,
//		IdleConnTimeout:       90 * time.Second,
//		TLSHandshakeTimeout:   5 * time.Second,
//		ExpectContinueTimeout: 1 * time.Second,
//		ForceAttemptHTTP2:     true,
//	}
//
//	httpClient = &http.Client{
//		Timeout:   3 * time.Second,
//		Transport: sharedTransport,
//	}
//)
//
//// init 在外部程序 (如 main) import 本包时自动执行
//func init() {
//	// 启动时预热：优先读本地磁盘缓存，如果没有再走网络。
//	// 这样保证程序跑起来后的第一次检测就是极速的。
//	v4, v6, err := loadCFRanges()
//	if err == nil {
//		CFRangesV4 = v4
//		CFRangesV6 = v6
//		cidrUpdateTime = time.Now()
//	} else {
//		fmt.Fprintf(os.Stderr, "[cfrpdetector] Warning: Initial CIDR load failed: %v\n", err)
//	}
//}
//
//// Result holds the detection outcome
//type Result struct {
//	IsCloudflareEdge bool
//	IsUsable         bool   // 是否真正能作为你的优选 IP 转发流量
//	HTTPStatusCode   int    // 返回的 HTTP 状态码
//	IsTLS            bool   // 是否支持 TLS
//	Confidence       string // High, Medium, Low
//	ConfidenceReason string // Explanation for the confidence level
//	Reason           []string
//	EdgeInfo         *EdgeInfo
//}
//
//// BatchTarget represents a target for batch detection
//type BatchTarget struct {
//	IP   string
//	Port int
//}
//
//// BatchResult represents the result of a batch detection task
//type BatchResult struct {
//	Target BatchTarget
//	Result *Result
//	Error  error
//}
//
//// EdgeInfo holds details about the Cloudflare edge node
//type EdgeInfo struct {
//	ColoCode string        // e.g. IAD, HKG
//	City     string        // Mapped location name
//	Country  string        // Mapped country
//	Region   string        // Mapped region
//	Latency  time.Duration // TCP connect latency
//}
//
//// CFLocation represents the structure of Cloudflare's locations.json
//type CFLocation struct {
//	IATA   string  `json:"iata"`
//	Lat    float64 `json:"lat"`
//	Lon    float64 `json:"lon"`
//	City   string  `json:"city"`
//	Region string  `json:"region"`
//	CCA2   string  `json:"cca2"` // JSON uses "cca2", not "country"
//}
//
//// Detect orchestrates the detection logic
//func Detect(ip string, port int, domain string) (*Result, error) {
//	res := &Result{
//		IsCloudflareEdge: false,
//		IsUsable:         false,
//		Reason:           []string{},
//	}
//
//	// 1. Check if IP is in Cloudflare CIDR ranges (Parallelized)
//	inRange, err := IsCloudflareIP(ip)
//	if err != nil {
//		fmt.Fprintf(os.Stderr, "Warning: failed to check IP range: %v\n", err)
//	}
//
//	cfTraits := 0
//	if inRange {
//		res.IsCloudflareEdge = true
//		res.Reason = append(res.Reason, "IP is within official Cloudflare CIDR ranges")
//		cfTraits++
//	}
//
//	// 2. Probe Protocol Support
//	probeHost := domain
//	if probeHost == "" {
//		probeHost = "www.cloudflare.com" // Default SNI/Host for probing
//	}
//
//	// Try TLS Handshake and remember the working SNI
//	workingSNI, tlsState, isTLS := probeTLSConcurrent(ip, port, domain)
//	res.IsTLS = isTLS
//
//	protocol := "http"
//	effectiveHost := probeHost
//	if isTLS {
//		protocol = "https"
//		effectiveHost = workingSNI
//		// Extract TLS details from the state we already captured
//		if tlsState != nil && len(tlsState.PeerCertificates) > 0 {
//			cert := tlsState.PeerCertificates[0]
//			tlsIsCF := false
//			if len(cert.Issuer.Organization) > 0 &&
//				strings.Contains(strings.ToLower(cert.Issuer.Organization[0]), "cloudflare") {
//				res.Reason = append(res.Reason, "TLS Certificate Issuer is Cloudflare")
//				tlsIsCF = true
//			}
//			if strings.Contains(strings.ToLower(cert.Subject.CommonName), "cloudflare") {
//				res.Reason = append(res.Reason, "TLS Certificate Subject CommonName contains cloudflare")
//				tlsIsCF = true
//			}
//			if tlsIsCF {
//				cfTraits++
//			}
//		}
//	}
//
//	// 3. Probe HTTP Application Layer
//	// Reuse the working SNI/Protocol to avoid redundant retries
//	isHTTP, httpReasons, statusCode := ProbeHTTP(ip, port, protocol, effectiveHost)
//	res.HTTPStatusCode = statusCode
//	if isHTTP {
//		cfTraits++
//		res.Reason = append(res.Reason, fmt.Sprintf("Service detected on %s", strings.ToUpper(protocol)))
//		res.Reason = append(res.Reason, httpReasons...)
//	}
//
//	// 核心逻辑判断：是否可用 (200~399 视为可用)
//	// 注意：这里的日志不再计入 cfTraits，避免误判
//	if statusCode >= 200 && statusCode < 400 {
//		res.IsUsable = true
//		if domain != "" && effectiveHost == domain {
//			res.Reason = append(res.Reason, fmt.Sprintf("✅ 成功使用你的域名 SNI/Host 穿透并获得响应 (Status: %d)", statusCode))
//		} else {
//			res.Reason = append(res.Reason, fmt.Sprintf("✅ 成功通过域名 (%s) 获得响应 (Status: %d)", effectiveHost, statusCode))
//		}
//	} else if statusCode > 0 {
//		res.IsUsable = false
//		if domain != "" && effectiveHost == domain {
//			res.Reason = append(res.Reason, fmt.Sprintf("❌ 域名请求被拒绝或后端异常 (Status: %d). 这通常是因为严格的 SNI 路由或反代黑名单。", statusCode))
//		} else {
//			res.Reason = append(res.Reason, fmt.Sprintf("❌ 域名 (%s) 请求返回异常 (Status: %d)", effectiveHost, statusCode))
//		}
//	}
//
//	// Determine overall confidence
//	if inRange {
//		if cfTraits > 1 {
//			res.Confidence = "High"
//			res.ConfidenceReason = "IP belongs to Cloudflare AND exhibits application-level traits (TLS/HTTP)"
//		} else {
//			res.Confidence = "Medium"
//			res.ConfidenceReason = "IP belongs to Cloudflare, but no active service traits detected"
//		}
//	} else {
//		if cfTraits > 0 {
//			res.IsCloudflareEdge = true
//			res.Confidence = "Low"
//			res.ConfidenceReason = "IP NOT in official ranges, but exhibits strong Cloudflare traits (Proxy/SaaS IP)"
//			res.Reason = append(res.Reason, "IP NOT in official ranges, but behaves like Cloudflare")
//		} else {
//			res.IsCloudflareEdge = false
//			res.Confidence = "None"
//			res.ConfidenceReason = "IP is not in Cloudflare ranges and shows no Cloudflare traits"
//		}
//	}
//
//	// 4. Fetch Edge Info (Reuse working protocol and host)
//	if res.IsCloudflareEdge {
//		edgeInfo := FetchEdgeInfo(ip, port, res.IsTLS, effectiveHost)
//		if edgeInfo != nil {
//			res.EdgeInfo = edgeInfo
//		}
//	}
//
//	return res, nil
//}
//
//// DetectBatch performs detection on multiple targets concurrently
//func DetectBatch(targets []BatchTarget, domain string, concurrency int) []BatchResult {
//	if concurrency <= 0 {
//		concurrency = 10
//	}
//	if concurrency > len(targets) {
//		concurrency = len(targets)
//	}
//
//	jobs := make(chan BatchTarget, len(targets))
//	results := make(chan BatchResult, len(targets))
//	var wg sync.WaitGroup
//
//	// Start workers
//	for i := 0; i < concurrency; i++ {
//		wg.Add(1)
//		go func() {
//			defer wg.Done()
//			for target := range jobs {
//				res, err := Detect(target.IP, target.Port, domain)
//				results <- BatchResult{
//					Target: target,
//					Result: res,
//					Error:  err,
//				}
//			}
//		}()
//	}
//
//	// Push jobs
//	for _, t := range targets {
//		jobs <- t
//	}
//	close(jobs)
//
//	// Collector
//	go func() {
//		wg.Wait()
//		close(results)
//	}()
//
//	var finalResults []BatchResult
//	for r := range results {
//		finalResults = append(finalResults, r)
//	}
//
//	return finalResults
//}
//
//// AutoDetectBatch 自动计算合适的并发数执行多目标检测
//// 算法：根据任务数量自适应调节，保障检测速度并防止触发 OS 句柄限制，最大线程数限制在 256
//func AutoDetectBatch(targets []BatchTarget, domain string) []BatchResult {
//	total := len(targets)
//	if total == 0 {
//		return []BatchResult{}
//	}
//
//	// 根据目标数量动态分配并发数，假设每个协程大约处理 5 个任务较为平滑
//	concurrency := total / 5
//
//	// 设置下限：即使目标很少，也至少保持 10 并发的基础窗口（实际会被下面限制为 total）
//	if concurrency < 10 {
//		concurrency = 10
//	}
//
//	// 设置上限：最大不超过 256
//	if concurrency > 256 {
//		concurrency = 256
//	}
//
//	// 如果计算出的并发数依然大于总任务数，直接等同于任务数
//	if concurrency > total {
//		concurrency = total
//	}
//	if len(targets) > 1 {
//		fmt.Printf("🚀 Detecting %d targets with concurrency %d...\n", len(targets), concurrency)
//	}
//	return DetectBatch(targets, domain, concurrency)
//}
//
//// AutoDetectBatchSimple 是提供给直接传入 IP:Port 字符串切片的一个便利方法
//func AutoDetectBatchSimple(ipPorts []string, defaultPort int, domain string) []BatchResult {
//	var targets []BatchTarget
//	for _, ipPort := range ipPorts {
//		ip := ipPort
//		port := defaultPort
//
//		// 简单解析可选的自定义端口 (例如 "1.1.1.1:443")
//		if strings.Contains(ipPort, ":") {
//			parsedIP, parsedPort, err := net.SplitHostPort(ipPort)
//			if err == nil {
//				ip = parsedIP
//				fmt.Sscanf(parsedPort, "%d", &port)
//			}
//		}
//
//		targets = append(targets, BatchTarget{
//			IP:   ip,
//			Port: port,
//		})
//	}
//
//	return AutoDetectBatch(targets, domain)
//}
//
//type tlsResult struct {
//	sni   string
//	state *tls.ConnectionState
//	err   error
//}
//
//// probeTLSConcurrent tries multiple SNIs in parallel and returns the first success
//func probeTLSConcurrent(ip string, port int, domain string) (string, *tls.ConnectionState, bool) {
//	snis := []string{""}
//	if domain != "" {
//		snis = append([]string{domain}, snis...)
//	}
//	if domain != "www.cloudflare.com" {
//		snis = append(snis, "www.cloudflare.com")
//	}
//
//	resultChan := make(chan tlsResult, len(snis))
//	done := make(chan struct{})
//	defer close(done)
//
//	for _, sni := range snis {
//		go func(s string) {
//			state, err := IsTLSPortDetailed(ip, port, s, done)
//			select {
//			case resultChan <- tlsResult{s, state, err}:
//			case <-done:
//			}
//		}(sni)
//	}
//
//	successCount := 0
//	for i := 0; i < len(snis); i++ {
//		res := <-resultChan
//		if res.err == nil {
//			return res.sni, res.state, true
//		}
//		successCount++
//	}
//
//	return "", nil, false
//}
//
//// IsTLSPortDetailed performs a single TLS handshake and returns the connection state
//func IsTLSPortDetailed(ip string, port int, sni string, done chan struct{}) (*tls.ConnectionState, error) {
//	conf := &tls.Config{
//		InsecureSkipVerify: true,
//		ServerName:         sni,
//	}
//	dialer := &net.Dialer{Timeout: 2 * time.Second}
//
//	// Use a goroutine to allow cancellation via 'done' channel
//	type connRes struct {
//		conn net.Conn
//		err  error
//	}
//	c := make(chan connRes, 1)
//	go func() {
//		conn, err := tls.DialWithDialer(dialer, "tcp", fmt.Sprintf("%s:%d", ip, port), conf)
//		c <- connRes{conn, err}
//	}()
//
//	select {
//	case <-done:
//		return nil, fmt.Errorf("cancelled")
//	case res := <-c:
//		if res.err != nil {
//			return nil, res.err
//		}
//		defer res.conn.Close()
//		state := res.conn.(*tls.Conn).ConnectionState()
//		return &state, nil
//	}
//}
//
//// FetchEdgeInfo fetches the Cloudflare edge information for a given IP and port
//func FetchEdgeInfo(ip string, port int, isTLS bool, hostHeader string) *EdgeInfo {
//	info := &EdgeInfo{}
//
//	doFetch := func(currentHost string) error {
//		protocol := "http"
//		// Create a temporary client that reuses the shared transport but has custom TLS config
//		client := *httpClient
//		transport := sharedTransport.Clone()
//
//		if isTLS {
//			protocol = "https"
//			transport.TLSClientConfig = &tls.Config{
//				InsecureSkipVerify: true,
//				ServerName:         currentHost,
//			}
//		}
//		client.Transport = transport
//
//		url := fmt.Sprintf("%s://%s:%d/cdn-cgi/trace", protocol, ip, port)
//
//		req, _ := http.NewRequest("GET", url, nil)
//		if currentHost != "" {
//			req.Host = currentHost
//		}
//		req.Header.Set("User-Agent", "Mozilla/5.0")
//
//		var connectStart time.Time
//		trace := &httptrace.ClientTrace{
//			ConnectStart: func(network, addr string) { connectStart = time.Now() },
//			ConnectDone: func(network, addr string, err error) {
//				if err == nil {
//					info.Latency = time.Since(connectStart)
//				}
//			},
//		}
//		req = req.WithContext(httptrace.WithClientTrace(req.Context(), trace))
//
//		resp, err := client.Do(req)
//		if err == nil {
//			defer resp.Body.Close()
//			body, _ := io.ReadAll(resp.Body)
//			lines := strings.Split(string(body), "\n")
//			for _, line := range lines {
//				if strings.HasPrefix(line, "colo=") {
//					info.ColoCode = strings.TrimPrefix(line, "colo=")
//					return nil
//				}
//			}
//		}
//		return fmt.Errorf("fetch failed")
//	}
//
//	// Proactively load locations if it's a CF node to ensure data is fresh
//	_, _ = getCFLocations()
//
//	err := doFetch(hostHeader)
//	if err != nil && hostHeader != "www.cloudflare.com" {
//		_ = doFetch("www.cloudflare.com")
//	}
//
//	if info.ColoCode != "" {
//		locs, err := getCFLocations()
//		if err == nil {
//			for _, loc := range locs {
//				if strings.EqualFold(loc.IATA, info.ColoCode) {
//					info.City = loc.City
//					info.Region = loc.Region
//					info.Country = loc.CCA2
//					break
//				}
//			}
//		}
//	}
//
//	if info.ColoCode == "" && info.Latency == 0 {
//		return nil
//	}
//	return info
//}
//
//func getCFLocations() ([]CFLocation, error) {
//	locMutex.RLock()
//	if !locUpdateTime.IsZero() && time.Since(locUpdateTime) < cacheDuration {
//		cached := locCache
//		locMutex.RUnlock()
//		return cached, nil
//	}
//	locMutex.RUnlock()
//
//	locMutex.Lock()
//	defer locMutex.Unlock()
//
//	if !locUpdateTime.IsZero() && time.Since(locUpdateTime) < cacheDuration {
//		return locCache, nil
//	}
//
//	locs, err := loadCFLocations()
//	if err != nil {
//		return nil, err
//	}
//
//	locCache = locs
//	locUpdateTime = time.Now()
//	return locs, nil
//}
//
//func loadCFLocations() ([]CFLocation, error) {
//	// Disk cache max age: 3 days
//	data, err := fetchOrLoad(cfLocationsURL, "locations", ".json", 3*24*time.Hour)
//	if err != nil {
//		return nil, err
//	}
//
//	var locs []CFLocation
//	if err := json.Unmarshal(data, &locs); err != nil {
//		return nil, err
//	}
//	return locs, nil
//}
//
//// IsTLSPort is deprecated, use probeTLSConcurrent instead or rely on Detect logic
//func IsTLSPort(ip string, port int, domain string) bool {
//	_, _, ok := probeTLSConcurrent(ip, port, domain)
//	return ok
//}
//
//// IsCloudflareIP checks if the given IP address is within Cloudflare's official CIDR ranges
//func IsCloudflareIP(ipStr string) (bool, error) {
//	ip, err := netip.ParseAddr(ipStr)
//	if err != nil {
//		return false, fmt.Errorf("invalid IP: %v", err)
//	}
//
//	// 调用 getCFRanges，利用 RWMutex 安全读取，并且会在过期时自动刷新
//	v4Ranges, v6Ranges, err := getCFRanges()
//	if err != nil {
//		return false, err
//	}
//
//	if ip.Is4() {
//		for _, prefix := range v4Ranges {
//			if prefix.Contains(ip) {
//				return true, nil
//			}
//		}
//	} else if ip.Is6() {
//		for _, prefix := range v6Ranges {
//			if prefix.Contains(ip) {
//				return true, nil
//			}
//		}
//	}
//	return false, nil
//}
//
//func fetchOrLoad(url, prefix, ext string, maxAge time.Duration) ([]byte, error) {
//	if err := os.MkdirAll("cfrpdata", 0755); err != nil {
//		return nil, fmt.Errorf("mkdir cfrpdata: %w", err)
//	}
//	files, err := os.ReadDir("cfrpdata")
//	var latestFile string
//	var latestTime time.Time
//
//	if err == nil {
//		for _, file := range files {
//			name := file.Name()
//			if strings.HasPrefix(name, prefix+"-") && strings.HasSuffix(name, ext) {
//				datePart := strings.TrimSuffix(strings.TrimPrefix(name, prefix+"-"), ext)
//				fileDate, err := time.Parse("2006-01-02", datePart)
//				if err == nil {
//					if fileDate.After(latestTime) {
//						latestTime = fileDate
//						latestFile = name
//					}
//				}
//			}
//		}
//	}
//
//	if latestFile != "" && time.Since(latestTime) < maxAge {
//		data, err := os.ReadFile(filepath.Join("cfrpdata", latestFile))
//		if err == nil {
//			return data, nil
//		}
//	}
//
//	resp, err := httpClient.Get(url)
//	if err != nil {
//		return nil, fmt.Errorf("fetch %s: %w", url, err)
//	}
//	defer resp.Body.Close()
//
//	if resp.StatusCode != http.StatusOK {
//		return nil, fmt.Errorf("fetch %s: status %d", url, resp.StatusCode)
//	}
//
//	data, err := io.ReadAll(resp.Body)
//	if err != nil {
//		return nil, fmt.Errorf("read body %s: %w", url, err)
//	}
//
//	today := time.Now().Format("2006-01-02")
//	newFilename := fmt.Sprintf("%s-%s%s", prefix, today, ext)
//	if err := os.WriteFile(filepath.Join("cfrpdata", newFilename), data, 0644); err != nil {
//		// Log error but don't fail, we have the data in memory
//		fmt.Fprintf(os.Stderr, "Warning: failed to save cache file %s: %v\n", newFilename, err)
//	}
//
//	// Cleanup old files
//	if files, err := os.ReadDir("cfrpdata"); err == nil {
//		for _, file := range files {
//			name := file.Name()
//			if name != newFilename && strings.HasPrefix(name, prefix+"-") && strings.HasSuffix(name, ext) {
//				_ = os.Remove(filepath.Join("cfrpdata", name))
//			}
//		}
//	}
//	return data, nil
//}
//
//func getCFRanges() ([]netip.Prefix, []netip.Prefix, error) {
//	// 这里恢复了你的懒加载和内存过期控制机制
//	cidrMutex.RLock()
//	if !cidrUpdateTime.IsZero() && time.Since(cidrUpdateTime) < cacheDuration {
//		v4 := CFRangesV4
//		v6 := CFRangesV6
//		cidrMutex.RUnlock()
//		return v4, v6, nil
//	}
//	cidrMutex.RUnlock()
//
//	cidrMutex.Lock()
//	defer cidrMutex.Unlock()
//
//	// Double check
//	if !cidrUpdateTime.IsZero() && time.Since(cidrUpdateTime) < cacheDuration {
//		return CFRangesV4, CFRangesV6, nil
//	}
//
//	v4Prefixes, v6Prefixes, err := loadCFRanges()
//	if err != nil {
//		return nil, nil, err
//	}
//
//	CFRangesV4 = v4Prefixes
//	CFRangesV6 = v6Prefixes
//	cidrUpdateTime = time.Now()
//	return v4Prefixes, v6Prefixes, nil
//}
//
//func loadCFRanges() ([]netip.Prefix, []netip.Prefix, error) {
//	var v4Prefixes []netip.Prefix
//	var v6Prefixes []netip.Prefix
//	var mu sync.Mutex
//	var wg sync.WaitGroup
//
//	urls := []struct {
//		url    string
//		prefix string
//		isV6   bool
//	}{
//		{cfIPv4URL, "ips-v4", false},
//		{cfIPv6URL, "ips-v6", true},
//	}
//
//	errChan := make(chan error, len(urls))
//
//	for _, u := range urls {
//		wg.Add(1)
//		go func(u struct {
//			url    string
//			prefix string
//			isV6   bool
//		}) {
//			defer wg.Done()
//			data, err := fetchOrLoad(u.url, u.prefix, ".txt", 7*24*time.Hour)
//			if err != nil {
//				errChan <- err
//				return
//			}
//			lines := strings.Split(string(data), "\n")
//			var localPrefixes []netip.Prefix
//			for _, ln := range lines {
//				ln = strings.TrimSpace(ln)
//				if ln == "" {
//					continue
//				}
//				p, err := netip.ParsePrefix(ln)
//				if err == nil {
//					localPrefixes = append(localPrefixes, p)
//				}
//			}
//			mu.Lock()
//			if u.isV6 {
//				v6Prefixes = append(v6Prefixes, localPrefixes...)
//			} else {
//				v4Prefixes = append(v4Prefixes, localPrefixes...)
//			}
//			mu.Unlock()
//		}(u)
//	}
//
//	wg.Wait()
//	close(errChan)
//
//	if len(v4Prefixes) == 0 && len(v6Prefixes) == 0 {
//		if err, ok := <-errChan; ok {
//			return nil, nil, err
//		}
//		return nil, nil, fmt.Errorf("empty cidr list")
//	}
//	return v4Prefixes, v6Prefixes, nil
//}
//
//// ProbeHTTP probes the target IP and port using the given protocol and domain SNI/Host
//func ProbeHTTP(ip string, port int, protocol string, domain string) (bool, []string, int) {
//	var reasons []string
//	url := fmt.Sprintf("%s://%s:%d", protocol, ip, port)
//
//	// Clone client and transport to set custom TLS config for this request
//	client := *httpClient
//	transport := sharedTransport.Clone()
//
//	if protocol == "https" {
//		transport.TLSClientConfig = &tls.Config{
//			InsecureSkipVerify: true,
//			ServerName:         domain,
//		}
//	}
//	client.Transport = transport
//
//	req, _ := http.NewRequest("GET", url, nil)
//	if domain != "" {
//		req.Host = domain // 【关键】注入 HTTP Host Header
//	}
//	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; CFRP-Detector/2.0)")
//
//	resp, err := client.Do(req)
//	if err != nil {
//		// Even if error, return the code 0 and reasons collected so far
//		return false, nil, 0
//	}
//	defer resp.Body.Close()
//
//	hasTraits := false
//	if strings.Contains(strings.ToLower(resp.Header.Get("Server")), "cloudflare") {
//		reasons = append(reasons, "HTTP Server header contains 'cloudflare'")
//		hasTraits = true
//	}
//	if resp.Header.Get("CF-RAY") != "" {
//		reasons = append(reasons, "HTTP response has CF-RAY header")
//		hasTraits = true
//	}
//
//	return hasTraits, reasons, resp.StatusCode
//}
//
//// ProbeTLS probes the target IP and port for TLS certificate details
//func ProbeTLS(ip string, port int, domain string) (bool, []string) {
//	var reasons []string
//
//	conf := &tls.Config{InsecureSkipVerify: true}
//	if domain != "" {
//		conf.ServerName = domain // 【关键】注入 SNI
//	}
//
//	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", fmt.Sprintf("%s:%d", ip, port), conf)
//	if err != nil {
//		return false, nil
//	}
//	defer conn.Close()
//
//	state := conn.ConnectionState()
//	if len(state.PeerCertificates) > 0 {
//		cert := state.PeerCertificates[0]
//
//		if len(cert.Issuer.Organization) > 0 &&
//			strings.Contains(strings.ToLower(cert.Issuer.Organization[0]), "cloudflare") {
//			reasons = append(reasons, "TLS Certificate Issuer is Cloudflare")
//		}
//
//		if strings.Contains(strings.ToLower(cert.Subject.CommonName), "cloudflare") {
//			reasons = append(reasons, "TLS Certificate Subject CommonName contains cloudflare")
//		}
//	}
//
//	return len(reasons) > 0, reasons
//}

func TestSpeedTestSingleIP(t *testing.T) {
	singleIP := SpeedTestSingleIP("216.40.86.189", 30000, "speed.cloudflare.com/__down?bytes=99999999", 3, true)
	fmt.Println(singleIP)
}
