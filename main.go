package main

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// PortResult 存储单个端口的扫描结果
type PortResult struct {
	Port    int
	Open    bool
	Service string
}

// ScanReport 扫描报告
type ScanReport struct {
	TargetIP     string
	StartPort    int
	EndPort      int
	StartTime    time.Time
	EndTime      time.Time
	OpenPorts    []PortResult
	TotalScanned int
	TotalOpen    int
}

// 常见端口对应的服务
var commonServices = map[int]string{
	20:    "FTP-Data",
	21:    "FTP",
	22:    "SSH",
	23:    "Telnet",
	25:    "SMTP",
	53:    "DNS",
	80:    "HTTP",
	110:   "POP3",
	111:   "RPCbind",
	135:   "MSRPC",
	139:   "NetBIOS",
	143:   "IMAP",
	443:   "HTTPS",
	445:   "SMB",
	993:   "IMAPS",
	995:   "POP3S",
	1433:  "MSSQL",
	1521:  "Oracle",
	3306:  "MySQL",
	3389:  "RDP",
	5432:  "PostgreSQL",
	6379:  "Redis",
	8080:  "HTTP-Proxy",
	8443:  "HTTPS-Alt",
	27017: "MongoDB",
}

func main() {
	fmt.Println("========================================")
	fmt.Println("       端口扫描器 (Port Scanner)")
	fmt.Println("========================================")
	fmt.Println()

	reader := bufio.NewReader(os.Stdin)

	fmt.Print("请输入目标服务器IP地址或域名: ")
	targetIP, _ := reader.ReadString('\n')
	targetIP = strings.TrimSpace(targetIP)

	if targetIP == "" {
		fmt.Println("错误: 目标地址不能为空")
		return
	}

	// 如果输入的是域名，解析成第一个 IP，避免每个端口连接时重复 DNS 解析
	if net.ParseIP(targetIP) == nil {
		hosts, err := net.LookupHost(targetIP)
		if err != nil || len(hosts) == 0 {
			fmt.Printf("错误: 无法解析目标地址 '%s'\n", targetIP)
			return
		}
		fmt.Printf("域名解析成功: %s -> %s\n", targetIP, hosts[0])
		targetIP = hosts[0]
	}

	fmt.Print("请输入起始端口 (默认 1): ")
	startPortStr, _ := reader.ReadString('\n')
	startPortStr = strings.TrimSpace(startPortStr)

	startPort := 1
	if startPortStr != "" {
		port, err := strconv.Atoi(startPortStr)
		if err != nil || port < 1 || port > 65535 {
			fmt.Println("错误: 起始端口无效 (范围: 1-65535)")
			return
		}
		startPort = port
	}

	fmt.Print("请输入结束端口 (默认 1024): ")
	endPortStr, _ := reader.ReadString('\n')
	endPortStr = strings.TrimSpace(endPortStr)

	endPort := 1024
	if endPortStr != "" {
		port, err := strconv.Atoi(endPortStr)
		if err != nil || port < 1 || port > 65535 {
			fmt.Println("错误: 结束端口无效 (范围: 1-65535)")
			return
		}
		endPort = port
	}

	if startPort > endPort {
		fmt.Println("错误: 起始端口不能大于结束端口")
		return
	}

	fmt.Print("请输入并发数 (默认 100, 最大 500): ")
	concurrencyStr, _ := reader.ReadString('\n')
	concurrencyStr = strings.TrimSpace(concurrencyStr)

	concurrency := 100
	if concurrencyStr != "" {
		c, err := strconv.Atoi(concurrencyStr)
		if err != nil || c < 1 || c > 500 {
			fmt.Println("错误: 并发数无效 (范围: 1-500)")
			return
		}
		concurrency = c
	}

	fmt.Print("请输入超时时间(秒) (默认 3): ")
	timeoutStr, _ := reader.ReadString('\n')
	timeoutStr = strings.TrimSpace(timeoutStr)

	timeout := 3
	if timeoutStr != "" {
		t, err := strconv.Atoi(timeoutStr)
		if err != nil || t < 1 || t > 30 {
			fmt.Println("错误: 超时时间无效 (范围: 1-30秒)")
			return
		}
		timeout = t
	}

	// 新增：重试次数配置
	fmt.Print("请输入重试次数 (默认 1, 最大 3，仅超时端口会重试): ")
	retryStr, _ := reader.ReadString('\n')
	retryStr = strings.TrimSpace(retryStr)

	retries := 1
	if retryStr != "" {
		r, err := strconv.Atoi(retryStr)
		if err != nil || r < 1 || r > 3 {
			fmt.Println("错误: 重试次数无效 (范围: 1-3)")
			return
		}
		retries = r
	}

	fmt.Println()
	fmt.Printf("扫描目标: %s\n", targetIP)
	fmt.Printf("端口范围: %d - %d\n", startPort, endPort)
	fmt.Printf("并发数: %d\n", concurrency)
	fmt.Printf("超时时间: %d秒\n", timeout)
	fmt.Printf("重试次数: %d 次，仅对超时端口生效\n", retries)
	fmt.Println()
	fmt.Print("按回车键开始扫描...")
	reader.ReadString('\n')
	fmt.Println()

	report := scanPorts(targetIP, startPort, endPort, concurrency, timeout, retries)

	sort.Slice(report.OpenPorts, func(i, j int) bool {
		return report.OpenPorts[i].Port < report.OpenPorts[j].Port
	})

	displayReport(report)

	saveReportToFile(report)
}

// scanPorts 执行端口扫描
func scanPorts(targetIP string, startPort, endPort, concurrency, timeout, retries int) ScanReport {
	report := ScanReport{
		TargetIP:  targetIP,
		StartPort: startPort,
		EndPort:   endPort,
		StartTime: time.Now(),
		OpenPorts: []PortResult{},
	}

	totalPorts := endPort - startPort + 1
	report.TotalScanned = totalPorts

	bufferSize := concurrency * 2
	if bufferSize > totalPorts {
		bufferSize = totalPorts
	}

	ports := make(chan int, bufferSize)
	results := make(chan PortResult, bufferSize)

	var wg sync.WaitGroup

	for i := 0; i < concurrency; i++ {
		wg.Add(1)

		go func() {
			defer wg.Done()

			for port := range ports {
				portRetries := getRetriesForPort(port, retries)
				result := checkPort(targetIP, port, timeout, portRetries)
				results <- result
			}
		}()
	}

	var resultWg sync.WaitGroup
	resultWg.Add(1)

	go func() {
		defer resultWg.Done()

		completed := 0

		for result := range results {
			completed++

			if result.Open {
				report.OpenPorts = append(report.OpenPorts, result)
				report.TotalOpen++
			}

			// 优化：不要每个端口都刷新终端，减少 I/O 开销
			if completed%100 == 0 || completed == totalPorts {
				percentage := float64(completed) / float64(totalPorts) * 100
				bar := generateProgressBar(percentage)
				fmt.Printf("\r扫描进度: [%s] %.1f%% (%d/%d)", bar, percentage, completed, totalPorts)
			}
		}

		fmt.Println()
	}()

	for port := startPort; port <= endPort; port++ {
		ports <- port
	}

	close(ports)

	wg.Wait()
	close(results)

	resultWg.Wait()

	report.EndTime = time.Now()

	return report
}

// getRetriesForPort 根据端口决定重试次数
func getRetriesForPort(port int, configuredRetries int) int {
	// 常见端口按用户配置重试
	if _, ok := commonServices[port]; ok {
		return configuredRetries
	}

	// 非常见端口默认只扫一次，避免全端口扫描被拖慢
	return 1
}

// checkPort 检查单个端口是否开放
func checkPort(ip string, port, timeout, retries int) PortResult {
	address := fmt.Sprintf("%s:%d", ip, port)

	result := PortResult{
		Port:    port,
		Open:    false,
		Service: "Unknown",
	}

	for retry := 0; retry < retries; retry++ {
		conn, err := net.DialTimeout("tcp", address, time.Duration(timeout)*time.Second)

		if err == nil {
			conn.Close()

			result.Open = true

			if service, ok := commonServices[port]; ok {
				result.Service = service
			} else {
				result.Service = "未知"
			}

			return result
		}

		// 只有超时才重试
		if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
			continue
		}

		// 连接被拒绝、无法路由等错误，通常可以直接判断为关闭或不可达
		break
	}

	return result
}

// generateProgressBar 生成进度条
func generateProgressBar(percentage float64) string {
	width := 30

	filled := int(percentage / 100 * float64(width))
	if filled > width {
		filled = width
	}

	return strings.Repeat("█", filled) + strings.Repeat("░", width-filled)
}

// displayReport 显示扫描报告
func displayReport(report ScanReport) {
	duration := report.EndTime.Sub(report.StartTime)

	fmt.Println()
	fmt.Println("========================================")
	fmt.Println("           扫描报告")
	fmt.Println("========================================")
	fmt.Printf("目标IP:      %s\n", report.TargetIP)
	fmt.Printf("端口范围:    %d - %d\n", report.StartPort, report.EndPort)
	fmt.Printf("扫描端口数:  %d\n", report.TotalScanned)
	fmt.Printf("开放端口数:  %d\n", report.TotalOpen)
	fmt.Printf("扫描耗时:    %.2f 秒\n", duration.Seconds())
	fmt.Println("----------------------------------------")

	if len(report.OpenPorts) == 0 {
		fmt.Println("未发现开放端口")
	} else {
		fmt.Println("开放端口列表:")
		fmt.Println()
		fmt.Printf("%-10s %-20s %-30s\n", "端口", "状态", "服务")
		fmt.Println(strings.Repeat("-", 60))

		for _, port := range report.OpenPorts {
			fmt.Printf("%-10d %-20s %-30s\n", port.Port, "开放", port.Service)
		}
	}

	fmt.Println("========================================")
}

// saveReportToFile 保存报告到文件
func saveReportToFile(report ScanReport) {
	filename := fmt.Sprintf("port_scan_report_%s_%s.txt",
		report.TargetIP,
		report.StartTime.Format("20060102_150405"))

	file, err := os.Create(filename)
	if err != nil {
		fmt.Printf("\n警告: 无法保存报告到文件: %v\n", err)
		return
	}

	defer file.Close()

	duration := report.EndTime.Sub(report.StartTime)

	writer := bufio.NewWriter(file)

	fmt.Fprintln(writer, "========================================")
	fmt.Fprintln(writer, "           端口扫描报告")
	fmt.Fprintln(writer, "========================================")
	fmt.Fprintln(writer)
	fmt.Fprintf(writer, "目标IP:      %s\n", report.TargetIP)
	fmt.Fprintf(writer, "端口范围:    %d - %d\n", report.StartPort, report.EndPort)
	fmt.Fprintf(writer, "扫描端口数:  %d\n", report.TotalScanned)
	fmt.Fprintf(writer, "开放端口数:  %d\n", report.TotalOpen)
	fmt.Fprintf(writer, "扫描开始:    %s\n", report.StartTime.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(writer, "扫描结束:    %s\n", report.EndTime.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(writer, "扫描耗时:    %.2f 秒\n", duration.Seconds())
	fmt.Fprintln(writer)
	fmt.Fprintln(writer, "----------------------------------------")
	fmt.Fprintln(writer)

	if len(report.OpenPorts) == 0 {
		fmt.Fprintln(writer, "未发现开放端口")
	} else {
		fmt.Fprintln(writer, "开放端口列表:")
		fmt.Fprintln(writer)
		fmt.Fprintf(writer, "%-10s %-20s %-30s\n", "端口", "状态", "服务")
		fmt.Fprintln(writer, strings.Repeat("-", 60))

		for _, port := range report.OpenPorts {
			fmt.Fprintf(writer, "%-10d %-20s %-30s\n", port.Port, "开放", port.Service)
		}
	}

	fmt.Fprintln(writer)
	fmt.Fprintln(writer, "========================================")
	fmt.Fprintln(writer, "报告生成时间:", time.Now().Format("2006-01-02 15:04:05"))

	if err := writer.Flush(); err != nil {
		fmt.Printf("\n警告: 写入报告失败: %v\n", err)
		return
	}

	fmt.Printf("\n报告已保存到: %s\n", filename)
}
