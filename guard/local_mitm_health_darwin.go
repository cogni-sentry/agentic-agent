//go:build darwin

package main

import (
	"context"
	"time"

	"agentic-agent/internal/macos"
	"agentic-agent/internal/telemetry"
)

func newPlatformLocalMITMTrustMonitor(
	certificatePath string,
	fingerprint string,
	update func(telemetry.LocalMITMHealthSnapshot),
) *localMITMTrustMonitor {
	return newLocalMITMTrustMonitor(
		localMITMTrustCheckInterval,
		func(parent context.Context) telemetry.LocalMITMHealthSnapshot {
			ctx, cancel := context.WithTimeout(parent, 5*time.Second)
			defer cancel()
			status, err := macos.CheckSystemRootCATrust(ctx, certificatePath)
			checkedAt := time.Now().UTC()
			snapshot := telemetry.LocalMITMHealthSnapshot{
				Supported:         true,
				FingerprintSHA256: fingerprint,
				CheckedAt:         checkedAt,
			}
			switch {
			case err != nil:
				snapshot.State = localMITMTrustStateUnavailable
				snapshot.Message = "无法验证终端 MITM 根证书的系统信任状态。请打开“钥匙串访问”检查 AgenticGuard MITM Root CA，或重新安装 AgenticGuard 安装包。"
				snapshot.LastError = err.Error()
			case status.Trusted:
				snapshot.Ready = true
				snapshot.CertificateTrusted = true
				snapshot.State = localMITMTrustStateReady
				snapshot.Message = "终端 MITM 根证书已受系统信任，流量可通过本地 MITM 正常检查。"
			case !status.Present:
				snapshot.State = localMITMTrustStateNotInstalled
				snapshot.Message = "终端 MITM 根证书尚未安装到系统信任库。请重新安装 AgenticGuard 安装包以修复。"
			default:
				snapshot.State = localMITMTrustStateUntrusted
				snapshot.Message = "终端 MITM 根证书已导入，但尚未获得系统 SSL 信任。请在“钥匙串访问”中将其设为始终信任，或重新安装 AgenticGuard 安装包。"
			}
			return snapshot
		},
		update,
	)
}
