package main

import (
	"os"
	"testing"
)

// BenchmarkDetectionPipeline 测试整个输入、检测、输出的流水线性能
func BenchmarkDetectionPipeline(b *testing.B) {
	// 1. 准备测试环境：创建一个临时的 IP 列表文件
	tmpInputFile := "bench_temp_ips.txt"
	tmpOutputFile := "bench_temp_results.csv"

	// 写入一些测试用的 Cloudflare IP
	testIPs := []byte("1.1.1.1:443\n1.0.0.1:443\n104.16.1.1:443\n104.16.2.2:443\n8.8.8.8:443\n")
	err := os.WriteFile(tmpInputFile, testIPs, 0644)
	if err != nil {
		b.Fatalf("Failed to create temp input file: %v", err)
	}
	// 测试结束后清理临时文件
	defer os.Remove(tmpInputFile)
	defer os.Remove(tmpOutputFile)

	// 2. 模拟你期望的命令行参数 Config
	cfg := Config{
		Domain:      "www.shopify.com",
		InputFile:   tmpInputFile,
		OutputFile:  tmpOutputFile,
		Concurrency: 50, // 你可以修改这里来测试不同并发度下的性能差异
	}

	// 3. 在计时开始前，先完成预备工作（排除文件读取带来的干扰）
	targets, err := collectTargets(cfg)
	if err != nil {
		b.Fatalf("Failed to collect targets: %v", err)
	}

	// 4. 重置计时器，真正开始压测核心逻辑
	b.ResetTimer()

	// b.N 是 Go 测试框架自动动态调整的循环次数
	for i := 0; i < b.N; i++ {
		// 执行并发检测
		jobResults := executeDetection(targets, cfg)
		// 执行结果写入 (CSV)
		handleOutput(targets, jobResults, cfg)
	}
}

// BenchmarkFileParsing 专门测试：只从外部文件读取和解析 IP 数据，不进行网络检测
// 这个压测用于评估你在 cmd.go 里写的收集器 (collectTargets) 的解析性能
func BenchmarkFileParsing(b *testing.B) {
	inputFile := "ip.txt"

	// 检查外部文件是否存在
	if _, err := os.Stat(inputFile); os.IsNotExist(err) {
		b.Fatalf("❌ 测试依赖的输入文件 %s 不存在，请先运行 generate_ips.go 生成！", inputFile)
	}

	cfg := Config{
		InputFile: inputFile,
		Args:      []string{}, // 确保没有命令行参数干扰
	}

	// 每次循环都会重新读取文件并解析，重点压测 I/O 和字符串处理
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		targets, err := collectTargets(cfg)
		if err != nil {
			b.Fatalf("Failed to parse file: %v", err)
		}
		// 简单的防编译器优化
		if len(targets) != 1000 {
			b.Fatalf("Expected 1000 targets, got %d", len(targets))
		}
	}
}

// BenchmarkDetectionPipeline 测试整个流水线：加载外部文件 -> 并发网络检测 -> 输出结果
func BenchmarkDetectionPipeline2(b *testing.B) {
	inputFile := "ip.txt"
	outputFile := "bench_temp_results.csv"

	if _, err := os.Stat(inputFile); os.IsNotExist(err) {
		b.Fatalf("❌ 测试依赖的输入文件 %s 不存在，请先运行 generate_ips.go 生成！", inputFile)
	}

	// 测试结束后只清理压测生成的输出结果，保留 ip.txt
	defer os.Remove(outputFile)

	// 模拟你实际运行 go run cmd.go -o results.csv -i ip.txt -domain www.shopify.com -c 100 的配置
	cfg := Config{
		Domain:      "www.shopify.com",
		InputFile:   inputFile,
		OutputFile:  outputFile,
		Concurrency: 100, // 给予较高的并发数进行压测
		Args:        []string{},
	}

	// 预加载：把读取文件的耗时排除在网络压测之外，让网络压测更纯粹
	targets, err := collectTargets(cfg)
	if err != nil {
		b.Fatalf("Failed to collect targets: %v", err)
	}

	b.Logf("✅ 成功从 %s 加载了 %d 个测试目标", inputFile, len(targets))

	// 重置计时器，真正开始压测并发逻辑和文件写入
	b.ResetTimer()

	for i := 0; i < b.N; i++ {
		// 1. 执行并发检测
		jobResults := executeDetection(targets, cfg)

		// 2. 执行结果写入 (验证 CSV 导出的性能)
		handleOutput(targets, jobResults, cfg)
	}
}

//func TestGenerateIPs(t *testing.T) {
//	// 初始化随机种子
//	rng := rand.New(rand.NewSource(time.Now().UnixNano()))
//	fileName := "ip.txt"
//
//	file, err := os.Create(fileName)
//	if err != nil {
//		fmt.Printf("❌ 创建文件失败: %v\n", err)
//		return
//	}
//	defer file.Close()
//
//	port := 443
//	count := 1000
//
//	for i := 0; i < count; i++ {
//		// 129.80.0.0/16 的前两个网段是固定的 129.80
//		// 后两个网段随机生成 (避开 0 和 255 这类特殊广播地址)
//		octet3 := rng.Intn(256)
//		octet4 := rng.Intn(254) + 1
//
//		// 格式化写入
//		line := fmt.Sprintf("129.80.%d.%d:%d\n", octet3, octet4, port)
//		file.WriteString(line)
//	}
//
//	fmt.Printf("✅ 成功生成 %d 个测试目标并写入到 %s\n", count, fileName)
//
//}
