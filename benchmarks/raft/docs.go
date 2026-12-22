// Package raft contains benchmarks comparing ydx/raft with etcd raft and
// hashicorp/raft under the same in-memory storage and transport conditions, and
// separately measures Dragonboat, whose LogDB is a persistent Pebble store and
// whose transport is loopback TCP rather than in memory. | Package raft 包含在
// 相同内存存储与传输条件下将 ydx/raft 与 etcd raft、hashicorp/raft 进行对比的
// 基准，并单独测量 Dragonboat：后者使用持久化 Pebble LogDB 与回环 TCP，而不是
// 内存存储与内存传输。
//
// The in-memory table uses one Raft group, in-memory persistence, an in-memory
// transport, the same 64-byte proposal payload, the same 100ms election cadence
// and waits for the proposal to be applied before the next operation. Dragonboat
// results must not be mixed into that table. | 内存表使用单组 Raft、内存持久化、
// 内存传输、相同的 64 字节提案负载与 100ms 选举节奏，并在下一次操作前等待提案被
// 应用。Dragonboat 的结果不得混入该表。
//
// Run from this directory with a workspace that maps ydx/raft to the local
// module: | 在本目录使用将 ydx/raft 映射到本地模块的工作区运行：
//
//	GOWORK=/path/to/ydx-raft.work go test -bench . -benchmem -count=5
package raft
