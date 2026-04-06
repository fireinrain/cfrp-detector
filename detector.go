package cfrpdetector

import (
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
	"strings"
	"sync"
	"time"
)

// CloudflareRanges URLs
const (
	cfIPv4URL      = "https://www.cloudflare.com/ips-v4"
	cfIPv6URL      = "https://www.cloudflare.com/ips-v6"
	cfLocationsURL = "https://raw.githubusercontent.com/Netrvin/cloudflare-colo-list/main/locations.json"
)

var (
	// Cache for CIDR ranges
	cidrCache      []netip.Prefix
	cidrUpdateTime time.Time
	cidrMutex      sync.RWMutex

	// Cache for Locations
	locCache      []CFLocation
	locUpdateTime time.Time
	locMutex      sync.RWMutex

	cacheDuration = 24 * time.Hour
)

// Result holds the detection outcome
type Result struct {
	IsCloudflareEdge bool
	IsUsable         bool   // 是否真正能作为你的优选 IP 转发流量
	HTTPStatusCode   int    // 返回的 HTTP 状态码
	Confidence       string // High, Medium, Low
	ConfidenceReason string // Explanation for the confidence level
	Reason           []string
	EdgeInfo         *EdgeInfo
}

// EdgeInfo holds details about the Cloudflare edge node
type EdgeInfo struct {
	ColoCode string        // e.g. IAD, HKG
	City     string        // Mapped location name
	Country  string        // Mapped country
	Region   string        // Mapped region
	Latency  time.Duration // TCP connect latency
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

	// 1. Check if IP is in Cloudflare CIDR ranges
	inRange, err := IsCloudflareIP(ip)
	if err != nil {
		fmt.Printf("Warning: failed to check IP range: %v\n", err)
	}
	if inRange {
		res.IsCloudflareEdge = true
		res.Reason = append(res.Reason, "IP is within official Cloudflare CIDR ranges")
	}

	// 2. Determine Protocol (HTTP or HTTPS)
	probeHost := domain
	if probeHost == "" {
		probeHost = "www.cloudflare.com" // Default SNI/Host for probing
	}

	isTLS := false
	if IsTLSPort(ip, port, probeHost) {
		isTLS = true
		// It's a TLS port, probe TLS details
		tlsMatch, tlsReasons := ProbeTLS(ip, port, probeHost)
		if tlsMatch {
			res.Reason = append(res.Reason, tlsReasons...)
		}
	}

	// 3. Probe HTTP/HTTPS Application Layer
	protocol := "http"
	if isTLS {
		protocol = "https"
	}

	isHTTP, httpReasons, statusCode := ProbeHTTP(ip, port, protocol, probeHost)
	res.HTTPStatusCode = statusCode
	if isHTTP {
		res.Reason = append(res.Reason, httpReasons...)
	}

	// 核心逻辑判断：是否可用 (200~399 视为可用)
	if statusCode >= 200 && statusCode < 400 {
		res.IsUsable = true
		if domain != "" {
			res.Reason = append(res.Reason, fmt.Sprintf("✅ 成功使用你的域名 SNI/Host 穿透并获得响应 (Status: %d)", statusCode))
		} else {
			res.Reason = append(res.Reason, fmt.Sprintf("✅ 成功通过默认域名 (%s) 获得响应 (Status: %d)", probeHost, statusCode))
		}
	} else if statusCode > 0 {
		// 探测到了响应，但状态码不符合预期
		res.IsUsable = false
		if domain != "" {
			res.Reason = append(res.Reason, fmt.Sprintf("❌ 域名请求被拒绝或后端异常 (Status: %d). 这通常是因为严格的 SNI 路由或反代黑名单。", statusCode))
		} else {
			res.Reason = append(res.Reason, fmt.Sprintf("❌ 默认域名请求返回异常 (Status: %d)", statusCode))
		}
	}

	// Determine overall confidence
	if inRange {
		if isHTTP || (isTLS && len(res.Reason) > 1) {
			res.Confidence = "High"
			res.ConfidenceReason = "IP belongs to Cloudflare AND exhibits application-level traits (TLS/HTTP)"
		} else {
			res.Confidence = "Medium"
			res.ConfidenceReason = "IP belongs to Cloudflare, but no active service traits detected"
		}
	} else {
		if isHTTP || (isTLS && len(res.Reason) > 0) {
			res.IsCloudflareEdge = true
			res.Confidence = "Low"
			res.ConfidenceReason = "IP NOT in official ranges, but exhibits strong Cloudflare traits (Proxy/SaaS IP)"
			res.Reason = append(res.Reason, "IP NOT in official ranges, but behaves like Cloudflare")
		} else {
			res.Confidence = "None"
			res.ConfidenceReason = "IP is not in Cloudflare ranges and shows no Cloudflare traits"
		}
	}

	// 4. Fetch Edge Info
	if res.IsCloudflareEdge {
		// 如果有自定义域名，用自定义域名去请求 /cdn-cgi/trace；否则用默认
		edgeInfo := FetchEdgeInfo(ip, port, isTLS, probeHost)
		if edgeInfo != nil {
			res.EdgeInfo = edgeInfo
		}
	}

	return res, nil
}

// FetchEdgeInfo fetches the Cloudflare edge information for a given IP and port
func FetchEdgeInfo(ip string, port int, isTLS bool, hostHeader string) *EdgeInfo {
	info := &EdgeInfo{}

	doFetch := func(currentHost string) error {
		protocol := "http"
		conf := &tls.Config{InsecureSkipVerify: true}

		if isTLS {
			protocol = "https"
			if currentHost != "" {
				conf.ServerName = currentHost // Always inject SNI if we have a host!
			}
		}

		url := fmt.Sprintf("%s://%s:%d/cdn-cgi/trace", protocol, ip, port)

		client := http.Client{
			Timeout: 3 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: conf,
			},
		}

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

// IsTLSPort actively probes if the port speaks TLS, injecting SNI if provided
func IsTLSPort(ip string, port int, domain string) bool {
	conf := &tls.Config{
		InsecureSkipVerify: true,
	}
	if domain != "" {
		conf.ServerName = domain // 【关键】注入 SNI
	}

	dialer := &net.Dialer{Timeout: 2 * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", fmt.Sprintf("%s:%d", ip, port), conf)
	if err != nil {
		return false
	}
	conn.Close()
	return true
}

// IsCloudflareIP checks if the given IP address is within Cloudflare's official CIDR ranges
func IsCloudflareIP(ipStr string) (bool, error) {
	ip, err := netip.ParseAddr(ipStr)
	if err != nil {
		return false, fmt.Errorf("invalid IP: %v", err)
	}

	ranges, err := getCFRanges()
	if err != nil {
		return false, err
	}

	for _, prefix := range ranges {
		if prefix.Contains(ip) {
			return true, nil
		}
	}
	return false, nil
}

func fetchOrLoad(url, prefix, ext string, maxAge time.Duration) ([]byte, error) {
	if err := os.MkdirAll("cfrpdata", 0755); err != nil {
		return nil, err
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
		return os.ReadFile(filepath.Join("cfrpdata", latestFile))
	}

	client := http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	today := time.Now().Format("2006-01-02")
	newFilename := fmt.Sprintf("%s-%s%s", prefix, today, ext)
	if err := os.WriteFile(filepath.Join("cfrpdata", newFilename), data, 0644); err != nil {
		return nil, err
	}

	if files, err := os.ReadDir("cfrpdata"); err == nil {
		for _, file := range files {
			name := file.Name()
			if name != newFilename && strings.HasPrefix(name, prefix+"-") && strings.HasSuffix(name, ext) {
				os.Remove(filepath.Join("cfrpdata", name))
			}
		}
	}
	return data, nil
}

func getCFRanges() ([]netip.Prefix, error) {
	cidrMutex.RLock()
	if !cidrUpdateTime.IsZero() && time.Since(cidrUpdateTime) < cacheDuration {
		cached := cidrCache
		cidrMutex.RUnlock()
		return cached, nil
	}
	cidrMutex.RUnlock()

	cidrMutex.Lock()
	defer cidrMutex.Unlock()

	if !cidrUpdateTime.IsZero() && time.Since(cidrUpdateTime) < cacheDuration {
		return cidrCache, nil
	}

	prefixes, err := loadCFRanges()
	if err != nil {
		return nil, err
	}

	cidrCache = prefixes
	cidrUpdateTime = time.Now()
	return prefixes, nil
}

func loadCFRanges() ([]netip.Prefix, error) {
	var prefixes []netip.Prefix
	// Disk cache max age: 7 days for IP ranges
	v4Data, err := fetchOrLoad(cfIPv4URL, "ips-v4", ".txt", 7*24*time.Hour)
	if err != nil {
		return nil, err
	}
	v4Lines := strings.Split(string(v4Data), "\n")
	for _, ln := range v4Lines {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		p, err := netip.ParsePrefix(ln)
		if err == nil {
			prefixes = append(prefixes, p)
		}
	}

	v6Data, err := fetchOrLoad(cfIPv6URL, "ips-v6", ".txt", 7*24*time.Hour)
	if err != nil {
		return nil, err
	}
	v6Lines := strings.Split(string(v6Data), "\n")
	for _, ln := range v6Lines {
		ln = strings.TrimSpace(ln)
		if ln == "" {
			continue
		}
		p, err := netip.ParsePrefix(ln)
		if err == nil {
			prefixes = append(prefixes, p)
		}
	}

	if len(prefixes) == 0 {
		return nil, fmt.Errorf("empty cidr list")
	}
	return prefixes, nil
}

// ProbeHTTP probes the target IP and port using the given protocol and domain SNI/Host
func ProbeHTTP(ip string, port int, protocol string, domain string) (bool, []string, int) {
	var reasons []string
	url := fmt.Sprintf("%s://%s:%d", protocol, ip, port)

	conf := &tls.Config{InsecureSkipVerify: true}
	if domain != "" {
		conf.ServerName = domain // Ensure SNI is injected
	}

	client := http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: conf,
		},
	}

	req, _ := http.NewRequest("GET", url, nil)
	if domain != "" {
		req.Host = domain // 【关键】注入 HTTP Host Header
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; CF-Detector/2.0)")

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
