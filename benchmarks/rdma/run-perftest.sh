#!/usr/bin/env bash
# run-perftest.sh runs the perftest C tools over the same message-size, depth
# and operation matrix as the ydx/rdma Go benchmarks, and appends normalized
# rows to YDX_RDMA_OUT. Run one role per host:
#
#   server: ./run-perftest.sh server
#   client: PERFTEST_SERVER=192.168.2.1 ./run-perftest.sh client
#
# Corrected four-host MTU setup: the mlx5_0 netdev MTU is 9000 on all hosts,
# while the RoCE verbs path MTU is 4096 (ibv_devinfo active_mtu). The script
# always passes -m 4096 and records both values. The older "4200/9000
# retry-exceeded" observation must be retested under this setup.
#
# Perftest flags used here:
#   -q  number of QPs (PERFTEST_QPS, default 1)
#   -t  tx queue depth       (DEPTHS)
#   -r  rx queue depth       (DEPTHS)
#   -s  message size         (SIZES; atomic tools use 8)
#   -n  iterations
#   -m  verbs path MTU       (4096)
#   -c  RC/UC connection type
#   -x  GID table index
#   -p  TCP control port
#   --report_gbits for bandwidth tools
set -euo pipefail

ROLE="${1:-}"
if [[ "$ROLE" != "server" && "$ROLE" != "client" ]]; then
	echo "usage: $0 server|client | 用法：$0 server|client" >&2
	exit 2
fi

DEVICE="${PERFTEST_DEVICE:-${YDX_RDMA_DEVICE:-mlx5_0}}"
IB_PORT="${PERFTEST_IB_PORT:-${YDX_RDMA_PORT:-1}}"
GID_INDEX="${PERFTEST_GID_INDEX:-${YDX_RDMA_GID_INDEX:-}}"
PATH_MTU="${PERFTEST_MTU:-${YDX_RDMA_MTU:-4096}}"
NETDEV_MTU="${PERFTEST_NETDEV_MTU:-9000}"
NETDEV="${PERFTEST_NETDEV:-${YDX_RDMA_NETDEV:-}}"
DEPTHS="${PERFTEST_DEPTHS:-16,64,256}"
SIZES="${PERFTEST_SIZES:-16,64,256,1024,4096,16384,65536,262144,1048576}"
OPS="${PERFTEST_OPS:-send_bw,write_bw,read_bw,atomic_bw}"
ITERS="${PERFTEST_ITERS:-2000}"
LAT_ITERS="${PERFTEST_LAT_ITERS:-1000}"
QPS="${PERFTEST_QPS:-1}"
TRANSPORT="${PERFTEST_TRANSPORT:-RC}"
BASE_PORT="${PERFTEST_PORT_BASE:-19555}"
CPU="${PERFTEST_CPU:-}"
SERVER="${PERFTEST_SERVER:-}"
RETRIES="${PERFTEST_CONNECT_RETRIES:-30}"
TIMEOUT="${PERFTEST_TIMEOUT:-180}"
OUT="${YDX_RDMA_OUT:-perftest-${ROLE}-$(hostname)-$(date +%Y%m%d-%H%M%S).csv}"
RAW_DIR="${PERFTEST_RAW_DIR:-${OUT%.csv}.raw}"

if [[ "$ROLE" == "client" && -z "$SERVER" ]]; then
	echo "client role requires PERFTEST_SERVER=host | 客户端需要 PERFTEST_SERVER" >&2
	exit 2
fi
if [[ "$TRANSPORT" != "RC" && "$TRANSPORT" != "UC" ]]; then
	echo "PERFTEST_TRANSPORT must be RC or UC | 传输类型必须为 RC 或 UC" >&2
	exit 2
fi

mkdir -p "$RAW_DIR"
HEADER='test,role,transport,op,msg_size,qps,workers,depth,batch,completions_per_batch,srq,iters,warmup,gbps,msgps,p50_ns,p99_ns,max_ns,avg_ns,errors,cpu,gomaxprocs,device,active_mtu,path_mtu,netdev_mtu,latency_scope,scaling_eff_pct,notes'
if [[ ! -s "$OUT" ]]; then
	printf '%s\n' "$HEADER" >"$OUT"
fi

# log_setup records the corrected MTU split and the CPU binding. | log_setup
# 记录修正后的 MTU 口径与 CPU 绑定。
log_setup() {
	echo "perftest role=$ROLE device=$DEVICE ib_port=$IB_PORT gid=${GID_INDEX:-auto} path_mtu=$PATH_MTU netdev_mtu=$NETDEV_MTU netdev=${NETDEV:-auto} cpu=${CPU:-unbound} out=$OUT"
	if [[ -n "$NETDEV" && -r "/sys/class/net/$NETDEV/mtu" ]]; then
		local observed
		observed=$(<"/sys/class/net/$NETDEV/mtu")
		echo "netdev $NETDEV kernel mtu=$observed (expected $NETDEV_MTU)"
	fi
	if command -v ibv_devinfo >/dev/null 2>&1; then
		ibv_devinfo -d "$DEVICE" -v 2>/dev/null | grep -E 'active_mtu|max_mtu|link_layer' | head -6 || true
	fi
}

# run_tool runs one perftest command, optionally pinned with taskset. | run_tool
# 运行一条 perftest 命令，可选 taskset 绑核。
run_tool() {
	if [[ -n "$CPU" ]] && command -v taskset >/dev/null 2>&1; then
		taskset -c "$CPU" timeout "$TIMEOUT" "$@"
	else
		timeout "$TIMEOUT" "$@"
	fi
}

# parse_bw extracts reported Gb/s and Mpps from a bandwidth output. It accepts
# both the classic column layout and lines labelled BW average. | parse_bw 从带宽
# 输出提取 Gb/s 与 Mpps，兼容经典列布局与带 BW average 标记的行。
parse_bw() {
	local file=$1
	awk '
		/BW average/ {header=1}
		/^[[:space:]]*[0-9]+[[:space:]]+[0-9]+[[:space:]]+[0-9.]+[[:space:]]+[0-9.]+/ {
			if (NF >= 5 && $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/) {
				size=$1; iters=$2; gbps=$4; mpps=$5
			}
		}
		END {
			if (iters == "" || gbps == "" || gbps+0 <= 0) exit 1
			printf "%s %s %.6f %.6f\n", size, iters, gbps, mpps*1000000
		}' "$file"
}

# parse_lat extracts usec latency columns and converts them to ns. p99 uses the
# 99% percentile column; p50 is not reported by perftest. | parse_lat 提取微秒
# 延迟列并转换为纳秒；p99 取 99% 列，perftest 不报告 p50。
parse_lat() {
	local file=$1
	awk '
		/^[[:space:]]*[0-9]+[[:space:]]+[0-9]+[[:space:]]+[0-9.]+[[:space:]]+[0-9.]+/ {
			if (NF >= 6 && $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/) {
				size=$1; iters=$2; min=$3; max=$4; avg=$6
				if (NF >= 9) { p99=$(NF-1); p999=$NF } else if (NF >= 8) { p99=$8; p999=$8 } else { p99=0; p999=0 }
				found=1
			}
		}
		END {
			if (!found) exit 1
			printf "%s %s %.0f %.0f %.0f %.0f %.0f\n", size, iters, min*1000, p99*1000, p999*1000, avg*1000, max*1000
		}' "$file"
}

# emit_row appends one normalized row; values are already shell/awk sanitized. |
# emit_row 追加一行规范化结果；各值已由 shell/awk 处理。
emit_row() {
	local test=$1 op=$2 size=$3 depth=$4 iters=$5 gbps=$6 msgps=$7 p50=$8 p99=$9 max=${10} avg=${11} errors=${12} scope=${13} note=${14}
	local cpu_field="${CPU:-unbound}"
	printf '%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%.3f,%.1f,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s\n' \
		"$test" "$ROLE" "perftest-$TRANSPORT" "$op" "$size" "$QPS" "$QPS" "$depth" 0 0 off \
		"$iters" 0 "$gbps" "$msgps" "$p50" "$p99" "$max" "$avg" "$errors" \
		"$cpu_field" 0 "$DEVICE" "$ACTIVE_MTU" "$PATH_MTU" "$OBSERVED_NETDEV_MTU" "$scope" 0 "$note" \
		>>"$OUT"
}

log_setup

# Record the observed active MTU and netdev MTU when the tools/sysfs expose
# them; fall back to the configured values. | 工具或 sysfs 可读时记录实际
# active MTU 与网卡 MTU，否则回退到配置值。
ACTIVE_MTU="${PERFTEST_ACTIVE_MTU:-}"
if [[ -z "$ACTIVE_MTU" ]] && command -v ibv_devinfo >/dev/null 2>&1; then
	ACTIVE_MTU=$(ibv_devinfo -d "$DEVICE" -v 2>/dev/null | awk '/active_mtu/ {print $2; exit}')
fi
if [[ -z "$ACTIVE_MTU" ]]; then
	ACTIVE_MTU="$PATH_MTU"
fi
OBSERVED_NETDEV_MTU="$NETDEV_MTU"
if [[ -n "$NETDEV" && -r "/sys/class/net/$NETDEV/mtu" ]]; then
	OBSERVED_NETDEV_MTU=$(<"/sys/class/net/$NETDEV/mtu")
fi

case_index=0
for op in ${OPS//,/ }; do
	tool="ib_${op}"
	if ! command -v "$tool" >/dev/null 2>&1; then
		echo "missing $tool; install perftest | 缺少 perftest 工具" >&2
		continue
	fi
	# Atomic operations are fixed 8-byte operands in perftest and have no
	# meaningful queue-depth knob; run them once per matrix using the first
	# depth label. | perftest 的原子操作固定为 8 字节操作数且没有有意义的队列
	# 深度旋钮；每个矩阵只按首个深度标签运行一次。
	op_sizes="$SIZES"
	op_depths="$DEPTHS"
	case "$op" in
	atomic_*)
		op_sizes="8"
		op_depths="${DEPTHS%%,*}"
		;;
	esac
	op_transport="$TRANSPORT"
	case "$op" in
	write_* | read_* | atomic_*) op_transport="RC" ;;
	esac
	for size in ${op_sizes//,/ }; do
		for depth in ${op_depths//,/ }; do
			port=$((BASE_PORT + case_index))
			case_index=$((case_index + 1))
			raw="$RAW_DIR/${op}-s${size}-d${depth}-${ROLE}.txt"
			# -q is the QP count, -t the tx depth and -r the rx depth. | -q 是
			# QP 数，-t 是发送队列深度，-r 是接收队列深度。
			args=(-d "$DEVICE" -i "$IB_PORT" -m "$PATH_MTU" -p "$port" -c "$op_transport")
			if [[ "$op" != atomic_* ]]; then
				args+=(-s "$size")
			fi
			if [[ "$op" == *_bw ]]; then
				args+=(-q "$QPS" -t "$depth" -n "$ITERS" --report_gbits)
				scope="perftest_bw"
			else
				args+=(-n "$LAT_ITERS")
				scope="perftest_half_rtt"
			fi
			# -r is only relevant for SEND; -t is only relevant for bandwidth. |
			# -r 仅对 SEND 有意义；-t 仅对带宽测试有意义。
			if [[ "$op" == send_* ]]; then
				args+=(-r "$depth")
			fi
			if [[ -n "$GID_INDEX" ]]; then
				args+=(-x "$GID_INDEX")
			fi
			if [[ "$ROLE" == "client" ]]; then
				args+=("$SERVER")
			fi
			ok=0
			attempt=1
			while [[ $attempt -le $RETRIES ]]; do
				if run_tool "$tool" "${args[@]}" >"$raw" 2>&1; then
					ok=1
					break
				fi
				# Server may not have reached this case yet; retry the port. | 服务端
				# 可能尚未到达该用例；重试同一端口。
				if [[ "$ROLE" != "client" ]]; then
					break
				fi
				attempt=$((attempt + 1))
				sleep 1
			done
			test="perftest_${op}"
			if [[ $ok -ne 1 ]]; then
				echo "FAILED $tool size=$size depth=$depth port=$port raw=$raw" >&2
				failed_iters="$LAT_ITERS"
				if [[ "$op" == *_bw ]]; then
					failed_iters="$ITERS"
				fi
				emit_row "$test" "$op" "$size" "$depth" "$failed_iters" 0 0 0 0 0 0 1 "$scope" "failed;see=$raw"
				continue
			fi
			if [[ "$op" == *_bw ]]; then
				if ! parsed=$(parse_bw "$raw"); then
					echo "PARSE FAILED $raw" >&2
					emit_row "$test" "$op" "$size" "$depth" "$ITERS" 0 0 0 0 0 0 1 "$scope" "parse_failed;see=$raw"
					continue
				fi
				read -r psize piters gbps msgps <<<"$parsed"
				emit_row "$test" "$op" "$psize" "$depth" "$piters" "$gbps" "$msgps" 0 0 0 0 0 "$scope" "raw=$raw"
			else
				if ! parsed=$(parse_lat "$raw"); then
					echo "PARSE FAILED $raw" >&2
					emit_row "$test" "$op" "$size" "$depth" "$LAT_ITERS" 0 0 0 0 0 0 1 "$scope" "parse_failed;see=$raw"
					continue
				fi
				read -r psize piters pmin p99 p999 pavg pmax <<<"$parsed"
				# perftest does not report p50; leave it zero. The max column is
				# t_max; p99.9 goes into the notes. | perftest 不报告 p50，保持为
				# 零；max 列取 t_max，p99.9 写入备注。
				emit_row "$test" "$op" "$psize" "$depth" "$piters" 0 0 0 "$p99" "$pmax" "$pavg" 0 "$scope" "raw=$raw;min_ns=$pmin;p999_ns=$p999"
			fi
		done
	done
done

echo "perftest matrix complete: rows appended to $OUT; raw output in $RAW_DIR"
