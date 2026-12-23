package legacy

import "github.com/shibingli/ydx/errs"

// legacyMarker is the newest snapshot marker seen in the legacy WAL. |
// legacyMarker 是旧 WAL 中见到的最新快照标记。
type legacyMarker struct {
	index uint64
	term  uint64
	found bool
}

// legacyState is the replayed state used to compare the source WAL with the
// migrated WAL. The rules mirror raft/v0.1.9 recovery exactly. |
// legacyState 是用于比较源 WAL 与迁移后 WAL 的重放状态；规则与 raft/v0.1.9
// 恢复完全一致。
type legacyState struct {
	entries []legacyEntry
	hs      legacyHardState
	base    uint64
	marker  legacyMarker
	hasHS   bool
}

// apply merges one decoded batch using the legacy recovery rules. |
// apply 按旧恢复规则合并一个已解码批次。
func (s *legacyState) apply(b legacyBatch) error {
	if b.hs != nil {
		s.hs = *b.hs
		s.hasHS = true
	}
	if b.hasSnapshot {
		s.noteMarker(b.snapIndex, b.snapTerm)
	}
	if b.truncate > 0 {
		cut := len(s.entries)
		for cut > 0 && s.entries[cut-1].index >= b.truncate {
			cut--
		}
		s.entries = s.entries[:cut]
	}
	if b.hasSnapshot && b.snapIndex >= s.base {
		s.base = b.snapIndex
		cut := 0
		for cut < len(s.entries) && s.entries[cut].index <= s.base {
			cut++
		}
		if cut > 0 {
			s.entries = append([]legacyEntry(nil), s.entries[cut:]...)
		}
	}
	if b.hasSnapshot && b.snapReset && b.snapIndex >= s.base {
		s.entries = nil
	}
	for i := range b.entries {
		e := b.entries[i]
		if e.index <= s.base {
			continue
		}
		if len(s.entries) == 0 {
			if e.index != s.base+1 {
				return errs.Detail(ErrCorrupt, "WAL gap: entry %d after base %d", e.index, s.base)
			}
			s.entries = append(s.entries, e)
			continue
		}
		first := s.entries[0].index
		last := s.entries[len(s.entries)-1].index
		switch {
		case e.index == last+1:
			s.entries = append(s.entries, e)
		case e.index <= last:
			if e.index < first {
				return errs.Detail(ErrCorrupt, "WAL entry %d before base %d", e.index, first)
			}
			diff := e.index - first
			if diff < uint64(len(s.entries)) {
				cut := int(diff)
				if s.entries[cut].term == e.term {
					continue
				}
				s.entries = s.entries[:cut]
			}
			s.entries = append(s.entries, e)
		default:
			return errs.Detail(ErrCorrupt, "WAL gap: entry %d after %d", e.index, last)
		}
	}
	return nil
}

// noteMarker keeps the newest snapshot marker, preferring the higher term on an
// equal index. | noteMarker 保留最新快照标记，索引相同时取更高任期。
func (s *legacyState) noteMarker(index, term uint64) {
	if !s.marker.found || index > s.marker.index ||
		(index == s.marker.index && term >= s.marker.term) {
		s.marker = legacyMarker{index: index, term: term, found: true}
	}
}

// finalCheck applies the legacy post-scan rule that the first retained entry
// must follow the snapshot base. | finalCheck 应用旧扫描后规则：首个保留日志项
// 必须紧跟快照基点。
func (s *legacyState) finalCheck() error {
	if len(s.entries) > 0 && s.entries[0].index != s.base+1 {
		return errs.Detail(ErrCorrupt, "WAL starts at %d, snapshot ends at %d",
			s.entries[0].index, s.base)
	}
	return nil
}

// equalLegacyState reports whether two replayed states are identical. |
// equalLegacyState 报告两个重放状态是否完全一致。
func equalLegacyState(a, b legacyState) bool {
	if a.hasHS != b.hasHS || a.hs != b.hs || a.base != b.base || a.marker != b.marker {
		return false
	}
	if len(a.entries) != len(b.entries) {
		return false
	}
	for i := range a.entries {
		if a.entries[i] != b.entries[i] {
			return false
		}
	}
	return true
}
