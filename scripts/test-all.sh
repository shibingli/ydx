#!/usr/bin/env bash
# Run build, vet and race tests for every module in the repository.
# | 对仓库内每个模块依次执行构建、静态检查与 race 测试。
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
status=0
while IFS= read -r gomod; do
  dir="$(dirname "$gomod")"
  echo "==> $dir"
  ( cd "$dir" && GOWORK=off go build ./... && GOWORK=off go vet ./... && GOWORK=off go test ./... -race ) || status=1
done < <(find "$root" -name go.mod -not -path '*/.git/*' | sort)

# Platform-specific suites default by OS, not by manual flags:
#   Linux: RDMA verbs suites for rdma/raft and the RDMA benchmark compile when
#          an RDMA device exists; io_uring and getdents paths are reached by the
#          normal module loop.
#   Darwin/Windows: those packages build their stubs; RDMA-only suites are
#          skipped. Windows race uses clang (test-all.ps1).
# 平台套件按操作系统默认开关：Linux 有 RDMA 设备时跑 rdma/raft 的 verbs 套件与
# RDMA 基准编译；Darwin/Windows 只构建桩实现并跳过 RDMA 专用套件。
case "$(uname -s)" in
  Linux)
    if [ -d /sys/class/infiniband ]; then
      echo "==> rdma (tags rdma)"
      ( cd "$root/rdma" && GOWORK=off go build -tags rdma ./... &&
        GOWORK=off go vet -tags rdma ./... &&
        GOWORK=off go test -tags rdma ./... -race ) || status=1
      echo "==> raft (tags rdma build/vet)"
      ( cd "$root/raft" && GOWORK=off go build -tags rdma ./... &&
        GOWORK=off go vet -tags rdma ./... ) || status=1
      echo "==> benchmarks/rdma (tags rdma compile)"
      ( cd "$root/benchmarks/rdma" &&
        GOWORK=off go test -tags rdma -run '^$' ./... ) || status=1
    fi
    ;;
esac
exit "$status"
