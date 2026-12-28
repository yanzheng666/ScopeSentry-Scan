// utils-------------------------------------
// @file      : dns.go
// @author    : Autumn
// @contact   : rainy-autumn@outlook.com
// @time      : 2024/9/17 17:25
// -------------------------------------------

package utils

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Autumn-27/ScopeSentry-Scan/internal/global"
	"github.com/Autumn-27/ScopeSentry-Scan/internal/types"
	"github.com/Autumn-27/ScopeSentry-Scan/pkg/logger"
	miekgdns "github.com/miekg/dns"
	"github.com/projectdiscovery/dnsx/libs/dnsx"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/retryabledns"
)

type DnsTools struct {
	Clinet *dnsx.DNSX
}

var DNS *DnsTools

const approvedDNSResolver = "223.5.5.5"
const ksubdomainBandwidth = "4k"

// DefaultResolvers remains exported for compatibility with existing plugins.
var DefaultResolvers = []string{"udp:" + approvedDNSResolver + ":53"}

func scannerDNSOptions() dnsx.Options {
	return dnsx.Options{
		BaseResolvers:     []string{"udp:" + approvedDNSResolver + ":53"},
		MaxRetries:        3,
		QuestionTypes:     []uint16{miekgdns.TypeA},
		TraceMaxRecursion: math.MaxUint16,
		Hostsfile:         true,
	}
}

func InitializeDnsTools() {
	dnsClient, err := dnsx.New(scannerDNSOptions())
	if err != nil {
		gologger.Error().Msg(fmt.Sprintf("DNS initialize error: %v", err))
		return
	}
	DNS = &DnsTools{
		Clinet: dnsClient,
	}
}

func (d *DnsTools) QueryOne(hostname string) *retryabledns.DNSData {
	rawResp, err := d.Clinet.QueryOne(hostname)
	if err != nil {
		gologger.Error().Msg(fmt.Sprintf("Dns QueryOne error: %v", err))
		return &retryabledns.DNSData{}
	}
	return rawResp
}

func (d *DnsTools) QueryMultiple(hostname string) (*retryabledns.DNSData, error) {
	return d.Clinet.QueryMultiple(hostname)
}

func (d *DnsTools) DNSdataToSubdomainResult(dnsData *retryabledns.DNSData) types.SubdomainResult {
	var recordType string
	switch {
	case len(dnsData.A) > 0:
		recordType = "A"
	case len(dnsData.AAAA) > 0:
		recordType = "AAAA"
	case len(dnsData.CNAME) > 0:
		recordType = "CNAME"
	case len(dnsData.MX) > 0:
		recordType = "MX"
	case len(dnsData.PTR) > 0:
		recordType = "PTR"
	case len(dnsData.SOA) > 0:
		recordType = "SOA"
	case len(dnsData.NS) > 0:
		recordType = "NS"
	case len(dnsData.TXT) > 0:
		recordType = "TXT"
	case len(dnsData.SRV) > 0:
		recordType = "SRV"
	case len(dnsData.CAA) > 0:
		recordType = "CAA"
	default:
		recordType = "UNKNOWN"
	}
	var value []string
	if recordType != "A" && recordType != "AAAA" {
		value = append(value, dnsData.CNAME...)
		value = append(value, dnsData.MX...)
		value = append(value, dnsData.PTR...)
		value = append(value, dnsData.NS...)
		value = append(value, dnsData.TXT...)
		value = append(value, dnsData.SRV...)
		value = append(value, dnsData.CAA...)
		//value = append(value, dnsData.AllRecords...)
	}
	var ip []string
	ip = append(ip, dnsData.A...)
	ip = append(ip, dnsData.AAAA...)
	return types.SubdomainResult{
		Host:  dnsData.Host,
		Type:  recordType,
		Value: value,
		IP:    ip,
	}
}

// KsubdomainVerify 利用Ksubdomain对域名进行验证
func (d *DnsTools) KsubdomainVerify(target []string, result chan string, timeout time.Duration, externalCtx context.Context, resolverFile ...string) {
	defer close(result)
	sendError := func(message string) {
		select {
		case result <- message:
		case <-externalCtx.Done():
		}
	}
	resolverPath, err := ksubdomainResolverFile(resolverFile...)
	if err != nil {
		sendError(fmt.Sprintf("KsubdomainVerify resolver configuration error: %v", err))
		return
	}
	randomString := Tools.GenerateRandomString(6)
	if len(target) == 0 {
		sendError("KsubdomainVerify target number is 0")
		return
	}
	filename := Tools.CalculateMD5(target[0] + randomString)
	targetPath := filepath.Join(global.ExtDir, "ksubdomain", "target", filename)
	resultPath := filepath.Join(global.ExtDir, "ksubdomain", "result", filename)
	defer Tools.DeleteFile(targetPath)
	defer Tools.DeleteFile(resultPath)

	err = Tools.WriteLinesToFile(targetPath, &target)
	if err != nil {
		sendError(fmt.Sprintf("KsubdomainVerify write input: %v", err))
		return
	}
	osType := runtime.GOOS
	var path string
	switch osType {
	case "windows":
		path = "ksubdomain.exe"
	case "linux":
		path = "ksubdomain"
	default:
		path = "ksubdomain"
	}
	args := ksubdomainVerifyArgs(targetPath, resultPath, resolverPath)
	command := filepath.Join(global.ExtDir, "ksubdomain", path)
	ctx, cancel := context.WithTimeout(externalCtx, timeout)
	defer cancel()
	logger.SlogInfo(fmt.Sprintf("ExecuteCommandWithTimeout cmd: %v args %v", command, args))
	started := time.Now()
	cmd := exec.CommandContext(ctx, command, args...)
	err = cmd.Run()
	elapsed := time.Since(started).Round(time.Millisecond)
	exitCode := -1
	if cmd.ProcessState != nil {
		exitCode = cmd.ProcessState.ExitCode()
	}
	status := "ok"
	fileStatus := "not_read"
	lines := 0
	defer func() {
		logger.SlogInfoLocal(fmt.Sprintf("ksubdomain diagnostic: run=%s input=%d exit_code=%d status=%s elapsed=%s result_file=%s raw_lines=%d", filename, len(target), exitCode, status, elapsed, fileStatus, lines))
	}()
	if err != nil {
		status = "command_error"
		if ctx.Err() != nil {
			status = ctx.Err().Error()
			err = ctx.Err()
		}
		sendError(fmt.Sprintf("KsubdomainVerify: %v", err))
		return
	}
	file, err := os.Open(resultPath)
	if os.IsNotExist(err) {
		fileStatus = "missing"
		return
	}
	if err != nil {
		fileStatus = "open_error"
		sendError(fmt.Sprintf("KsubdomainVerify open result: %v", err))
		return
	}
	defer file.Close()
	fileStatus = "read_ok"
	lines, err = streamKsubdomainResults(externalCtx, file, result)
	if err != nil {
		fileStatus = "read_incomplete"
		sendError(fmt.Sprintf("KsubdomainVerify read result: %v", err))
	}
}

func streamKsubdomainResults(ctx context.Context, input io.Reader, result chan<- string) (int, error) {
	reader := bufio.NewReader(input)
	count := 0
	for {
		if err := ctx.Err(); err != nil {
			return count, err
		}
		line, err := reader.ReadString('\n')
		if err != nil && err != io.EOF {
			return count, err
		}
		if len(line) > 0 {
			select {
			case result <- strings.TrimSpace(line):
				count++
			case <-ctx.Done():
				return count, ctx.Err()
			}
		}
		if err == io.EOF {
			return count, nil
		}
	}
}

func ksubdomainVerifyArgs(targetPath, resultPath string, resolverFile ...string) []string {
	args := []string{"v", "-f", targetPath, "-o", resultPath, "-b", ksubdomainBandwidth}
	if len(resolverFile) > 0 && strings.TrimSpace(resolverFile[0]) != "" {
		args = append(args, "-r", resolverFile[0])
	}
	return args
}

func ksubdomainResolverFile(resolverFile ...string) (string, error) {
	path := strings.TrimSpace(os.Getenv("KSUBDOMAIN_RESOLVER_FILE"))
	if len(resolverFile) > 0 && strings.TrimSpace(resolverFile[0]) != "" {
		path = strings.TrimSpace(resolverFile[0])
	}
	if path == "" {
		path = "/apps/config/resolvers.txt"
	}

	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("resolver file %q: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("resolver path %q is not a regular file", path)
	}

	content, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read resolver file %q: %w", path, err)
	}
	resolvers := strings.Fields(string(content))
	if len(resolvers) != 1 || resolvers[0] != approvedDNSResolver {
		return "", fmt.Errorf("resolver file %q must contain only the approved resolver %s", path, approvedDNSResolver)
	}
	return path, nil
}

// KsubdomainResultToStruct 将ksubdomain执行的结果转为SubdomainResult结构
func (d DnsTools) KsubdomainResultToStruct(input string) types.SubdomainResult {
	if strings.Contains(input, "=>") {
		Domains := strings.Split(input, "=>")
		logger.SlogDebugLocal(fmt.Sprintf("Received DNS message in Ksubdoamin: %v", Domains))
		_domain := types.SubdomainResult{}
		_domain.Host = Domains[0]
		_domain.Type = "A"
		for i := 1; i < len(Domains); i++ {
			containsSpace := strings.Contains(Domains[i], " ")
			if containsSpace {
				result := strings.SplitN(Domains[i], " ", 2)
				_domain.Type = result[0]
				_domain.Value = append(_domain.Value, result[1])
			} else {
				_domain.IP = append(_domain.IP, Domains[i])
			}
		}
		time := Tools.GetTimeNow()
		_domain.Time = time
		return _domain
	}
	return types.SubdomainResult{}
}
