package cfrpdetector

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// 提前编译正则，避免在循环中重复编译消耗CPU
var coloRegex = regexp.MustCompile(`colo=([A-Z]+)`)

// IncreaseFDLimit tries to raise file descriptor limits (Linux/macOS)
// On Windows it does nothing.
func IncreaseFDLimit(target uint64) error {
	switch runtime.GOOS {
	case "linux", "darwin":
		return increaseFDUnix(target)
	case "windows":
		// Windows 没有 RLIMIT_NOFILE
		return nil
	default:
		return fmt.Errorf("unsupported OS: %s", runtime.GOOS)
	}
}

// 提升文件描述符上限
func increaseFDUnix(target uint64) error {
	var rlim syscall.Rlimit

	err := syscall.Getrlimit(syscall.RLIMIT_NOFILE, &rlim)
	if err != nil {
		return fmt.Errorf("getrlimit failed: %w", err)
	}

	fmt.Printf("Current FD limit: cur=%d max=%d\n", rlim.Cur, rlim.Max)

	// 如果已经足够
	if rlim.Cur >= target {
		return nil
	}

	// 目标不能超过 max
	newLimit := target
	if target > rlim.Max {
		newLimit = rlim.Max
	}

	rlim.Cur = newLimit

	err = syscall.Setrlimit(syscall.RLIMIT_NOFILE, &rlim)
	if err != nil {
		return fmt.Errorf("setrlimit failed: %w", err)
	}

	fmt.Printf("FD limit updated: %d\n", newLimit)
	return nil
}

// FastDetect 执行极速探测 (高度还原 iptest.go 的一击脱离逻辑)
// 仅发送一次 /cdn-cgi/trace 请求，成功即视为有效，失败立即丢弃。
func FastDetect(ip string, port int, domain string, isTLS bool, maxDuration time.Duration) (*Result, error) {
	res := &Result{
		IsCloudflareEdge: false,
		IsUsable:         false,
		IsTLS:            isTLS,
		Reason:           []string{},
	}

	protocol := "http://"
	if isTLS {
		protocol = "https://"
	}
	reqURL := protocol + domain + "/cdn-cgi/trace"

	// 1. 全局绝对超时控制 (核心提速点)
	ctx, cancel := context.WithTimeout(context.Background(), maxDuration)
	defer cancel()

	start := time.Now()
	targetAddr := net.JoinHostPort(ip, strconv.Itoa(port))
	dialer := &net.Dialer{Timeout: 1 * time.Second} // 底层 TCP 拨号最多等 1 秒

	// 2. 建立 TCP 连接
	conn, err := dialer.DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		return res, fmt.Errorf("dial failed: %w", err)
	}
	tcpDuration := time.Since(start)

	// 3. 配置 HTTP 客户端的 Transport
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return conn, nil // 劫持底层连接，防止二次拨号
		},
		DisableKeepAlives: true, // 打完就跑
	}

	if isTLS {
		transport.TLSClientConfig = &tls.Config{
			ServerName:         domain, // 注入 SNI
			InsecureSkipVerify: true,   // 忽略证书错误，加速握手
		}
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   maxDuration, // 兜底 HTTP 超时
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse // 阻断重定向欺骗
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return res, err
	}

	// 注入 Host 头
	req.Host = domain
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Close = true

	// 4. 发送请求
	resp, err := client.Do(req)
	if err != nil {
		return res, fmt.Errorf("http request failed: %w", err)
	}
	defer resp.Body.Close()

	// 5. 校验结果
	if resp.StatusCode != http.StatusOK {
		return res, fmt.Errorf("bad status: %d", resp.StatusCode)
	}
	serverHeader := strings.ToLower(resp.Header.Get("Server"))
	if !strings.Contains(serverHeader, "cloudflare") {
		return res, fmt.Errorf("not a cloudflare server")
	}

	// 读取前 10KB 响应体
	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 1024*10))
	if err != nil {
		return res, fmt.Errorf("read body failed: %w", err)
	}
	bodyString := string(bodyBytes)

	// 6. 正则提取 Colo 机房信息
	if strings.Contains(bodyString, "uag=Mozilla/5.0") {
		matches := coloRegex.FindStringSubmatch(bodyString)
		if len(matches) > 1 {
			coloCode := matches[1]

			res.IsCloudflareEdge = true
			res.IsUsable = true
			res.HTTPStatusCode = resp.StatusCode
			res.Confidence = "High"

			edgeInfo := &EdgeInfo{
				ColoCode: coloCode,
				Latency:  tcpDuration,
			}

			// 尝试补充城市和国家信息 (内存读取，极速)
			locs, err := getCFLocations()
			if err == nil {
				for _, loc := range locs {
					if strings.EqualFold(loc.IATA, coloCode) {
						edgeInfo.City = loc.City
						edgeInfo.Region = loc.Region
						edgeInfo.Country = loc.CCA2
						break
					}
				}
			}
			res.EdgeInfo = edgeInfo
			return res, nil
		}
	}

	return res, fmt.Errorf("missing colo info")
}

// FastDetectBatch 极速并发探测入口
func FastDetectBatch(targets []BatchTarget, domain string, isTLS bool, concurrency int) []BatchResult {
	total := len(targets)
	if total == 0 {
		return []BatchResult{}
	}
	if concurrency <= 0 {
		concurrency = 100 // 极速模式下，默认并发可以开得非常高
	}
	if concurrency > total {
		concurrency = total
	}

	fmt.Printf("🚀 开启极速探测: 共有 %d 个目标，启动 %d 个并发队列...\n", total, concurrency)

	jobs := make(chan BatchTarget, total)
	resChan := make(chan BatchResult, total)
	var wg sync.WaitGroup
	var count atomic.Int32

	// 1. 启动 Worker
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for target := range jobs {
				// 使用 2 秒全局超时进行极速探测
				res, err := FastDetect(target.IP, target.Port, domain, isTLS, 2*time.Second)
				resChan <- BatchResult{
					Target: target,
					Result: res,
					Error:  err,
				}

				c := count.Add(1)
				fmt.Printf("\r⏳ 探测进度: %d / %d", c, total)
			}
		}()
	}

	// 2. 下发任务
	for _, t := range targets {
		jobs <- t
	}
	close(jobs)

	// 3. 收集结果
	var finalResults []BatchResult
	for i := 1; i <= total; i++ {
		finalResults = append(finalResults, <-resChan)
	}
	wg.Wait()
	fmt.Println("\n✅ 探测完成!")

	return finalResults
}

// FastSpeedTestSingleIP 极速单线程测速 (使用 io.Copy(io.Discard) 模式)
// 返回 Bytes/s (int64) 格式，以便与 cmd.go 的格式化对齐
func FastSpeedTestSingleIP(ip string, port int, targetURL string, isTLS bool) int64 {
	protocol := "http://"
	if isTLS {
		protocol = "https://"
	}
	if !strings.HasPrefix(targetURL, "http://") && !strings.HasPrefix(targetURL, "https://") {
		targetURL = protocol + targetURL
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	targetAddr := net.JoinHostPort(ip, strconv.Itoa(port))
	dialer := &net.Dialer{Timeout: 1 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", targetAddr)
	if err != nil {
		return 0
	}

	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return conn, nil
			},
			DisableKeepAlives: true,
		},
		Timeout: 5 * time.Second,
	}

	if isTLS {
		client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}

	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")
	req.Close = true

	startTime := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0
	}
	defer resp.Body.Close()

	// 极速读取模式：直接丢弃写入内存，统计读取的字节数
	written, _ := io.Copy(io.Discard, resp.Body)
	duration := time.Since(startTime).Seconds()

	if duration == 0 {
		return 0
	}

	// 转换为 Bytes/s，转为 int64 与现有模型保持一致
	speedBytesPerSec := float64(written) / duration
	return int64(speedBytesPerSec)
}

// FastSpeedTestBatchKept 极速并发测速 (全量保留节点，原地更新)
func FastSpeedTestBatchKept(results []BatchResult, targetURL string, isTLS bool, concurrency int) []BatchResult {
	finalResults := make([]BatchResult, len(results))
	copy(finalResults, results)

	var validIndices []int
	for i, r := range finalResults {
		if r.Error == nil && r.Result != nil && r.Result.IsUsable && r.Result.IsCloudflareEdge {
			validIndices = append(validIndices, i)
		}
	}

	totalValid := len(validIndices)
	if totalValid > 0 {
		if concurrency <= 0 {
			concurrency = totalValid / 3
		}
		if concurrency < 2 {
			concurrency = 2
		}
		if concurrency > 8 {
			concurrency = 8
		}
		if concurrency > totalValid {
			concurrency = totalValid
		}

		fmt.Printf("🚀 开启极速测速: 共有 %d 个可用节点，启动 %d 个并发...\n", totalValid, concurrency)

		type job struct {
			index  int
			target BatchTarget
		}
		jobs := make(chan job, totalValid)
		var wg sync.WaitGroup
		var count atomic.Int32

		for i := 0; i < concurrency; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for j := range jobs {
					// 调用极速单线程测速
					speed := FastSpeedTestSingleIP(j.target.IP, j.target.Port, targetURL, isTLS)

					res := finalResults[j.index].Result
					if res.EdgeInfo == nil {
						res.EdgeInfo = &EdgeInfo{ColoCode: "未知"}
					}
					res.EdgeInfo.DownloadSpeed = float64(speed)

					c := count.Add(1)
					fmt.Printf("\r⏳ 测速进度: %d / %d", c, totalValid)
				}
			}()
		}

		for _, idx := range validIndices {
			jobs <- job{index: idx, target: finalResults[idx].Target}
		}
		close(jobs)
		wg.Wait()
		fmt.Println("\n✅ 测速完成!")
	}

	// 排序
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

		if speedI > 0 && speedJ > 0 {
			return speedI > speedJ
		}
		if speedI > 0 && speedJ <= 0 {
			return true
		}
		if speedI <= 0 && speedJ > 0 {
			return false
		}
		return latI < latJ
	})

	return finalResults
}

// -----------------------------------------------------------------------------
// Auto 自动并发版本包装器 (适配 fast_scanner.go)
// -----------------------------------------------------------------------------

// AutoFastDetectBatch 极速探测的自适应并发版本
// 算法：根据任务数量自适应调节，保障检测速度并防止触发 OS 句柄限制，最大并发限制在 256
func AutoFastDetectBatch(targets []BatchTarget, domain string, isTLS bool) []BatchResult {
	total := len(targets)
	if total == 0 {
		return []BatchResult{}
	}

	// 根据目标数量动态分配并发数，假设每个协程处理 5 个任务较为平滑
	concurrency := total / 5

	if concurrency < 10 {
		concurrency = 10
	}
	if concurrency > 256 {
		concurrency = 256
	}
	if concurrency > total {
		concurrency = total
	}

	return FastDetectBatch(targets, domain, isTLS, concurrency)
}

// AutoFastDetectBatchSimple 提供给直接传入 IP:Port 字符串切片的便利方法 (自适应极速版)
func AutoFastDetectBatchSimple(ipPorts []string, defaultPort int, domain string, isTLS bool) []BatchResult {
	var targets []BatchTarget
	for _, ipPort := range ipPorts {
		ip := ipPort
		port := defaultPort

		if strings.Contains(ipPort, ":") {
			parsedIP, parsedPortStr, err := net.SplitHostPort(ipPort)
			if err == nil {
				ip = parsedIP
				if p, err := strconv.Atoi(parsedPortStr); err == nil {
					port = p
				}
			}
		}

		targets = append(targets, BatchTarget{
			IP:   ip,
			Port: port,
		})
	}

	return AutoFastDetectBatch(targets, domain, isTLS)
}

// AutoFastSpeedTestBatchKept 极速测速的自适应并发版本 (全量保留节点，原地更新)
// 算法：严格控制测速并发上限，防止本地网卡带宽被挤爆导致测试失真，最大并发限制在 8
func AutoFastSpeedTestBatchKept(results []BatchResult, targetURL string, isTLS bool) []BatchResult {
	// 先统计有效节点数量，用来计算安全的测速并发数
	validCount := 0
	for _, r := range results {
		if r.Error == nil && r.Result != nil && r.Result.IsUsable && r.Result.IsCloudflareEdge {
			validCount++
		}
	}

	if validCount == 0 {
		// 没有可用节点直接复用原逻辑返回
		return FastSpeedTestBatchKept(results, targetURL, isTLS, 1)
	}

	concurrency := validCount / 3

	if concurrency < 2 {
		concurrency = 2
	}
	if concurrency > 8 {
		concurrency = 8 // 核心护栏：无论你有多少 IP，同时测速的不能超过 8 个
	}
	if concurrency > validCount {
		concurrency = validCount
	}

	return FastSpeedTestBatchKept(results, targetURL, isTLS, concurrency)
}
