package assetdiscovery

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/syndtr/goleveldb/leveldb"
	"github.com/syndtr/goleveldb/leveldb/comparer"
	"github.com/syndtr/goleveldb/leveldb/opt"
)

const (
	levelDBLogBlockSize          = 32 * 1024
	maxLocalConversationLogBytes = 32 << 20
	maxLocalConversationDBBytes  = 256 << 20
	maxLocalConversationEntries  = 250_000
)

// chromiumIndexedDBComparer matches the on-disk comparator reported by
// Chromium's IndexedDB LevelDB implementation. The collector only iterates
// every persisted record; it never performs point lookups or rewrites the
// application's database.
type chromiumIndexedDBComparer struct{ comparer.Comparer }

func (chromiumIndexedDBComparer) Name() string { return "idb_cmp1" }

type localIndexedDBFile struct {
	path    string
	name    string
	size    int64
	modTime time.Time
}

func scanChromiumIndexedDB(
	ctx context.Context,
	directory string,
	observe func([]byte),
) error {
	files, err := listLocalIndexedDBFiles(directory)
	if err != nil {
		return err
	}
	if len(files) == 0 || observe == nil {
		return nil
	}
	var firstErr error
	for _, file := range files {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !strings.HasSuffix(strings.ToLower(file.name), ".log") {
			continue
		}
		raw, readErr := readLocalFileTail(file.path, file.size, maxLocalConversationLogBytes)
		if readErr != nil {
			if firstErr == nil {
				firstErr = readErr
			}
			continue
		}
		values, parseErr := readChromiumLevelDBWAL(raw)
		if parseErr != nil {
			if firstErr == nil {
				firstErr = parseErr
			}
			continue
		}
		for index, value := range values {
			if index >= maxLocalConversationEntries {
				break
			}
			if index%256 == 0 && ctx.Err() != nil {
				return ctx.Err()
			}
			observe(value)
		}
	}
	tableErr := scanChromiumIndexedDBTables(ctx, files, observe)
	if tableErr != nil && firstErr == nil {
		firstErr = tableErr
	}
	return firstErr
}

func listLocalIndexedDBFiles(directory string) ([]localIndexedDBFile, error) {
	entries, err := os.ReadDir(directory)
	if err != nil {
		return nil, err
	}
	files := make([]localIndexedDBFile, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		name := entry.Name()
		lower := strings.ToLower(name)
		if name == "LOCK" || name == "LOG" || name == "LOG.old" {
			continue
		}
		if !strings.HasSuffix(lower, ".log") &&
			!strings.HasSuffix(lower, ".ldb") &&
			!strings.HasSuffix(lower, ".sst") {
			continue
		}
		info, statErr := entry.Info()
		if statErr != nil || !info.Mode().IsRegular() || info.Size() <= 0 ||
			info.Size() > maxLocalConversationDBBytes {
			continue
		}
		files = append(files, localIndexedDBFile{
			path: filepath.Join(directory, name), name: name,
			size: info.Size(), modTime: info.ModTime(),
		})
	}
	sort.Slice(files, func(left, right int) bool {
		if !files[left].modTime.Equal(files[right].modTime) {
			return files[left].modTime.After(files[right].modTime)
		}
		return files[left].name > files[right].name
	})
	return files, nil
}

func readLocalFileTail(path string, size, limit int64) ([]byte, error) {
	if size <= 0 {
		return nil, nil
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	offset := int64(0)
	if size > limit {
		offset = ((size - limit) / levelDBLogBlockSize) * levelDBLogBlockSize
		if offset < size-limit {
			offset += levelDBLogBlockSize
		}
	}
	if _, err := file.Seek(offset, io.SeekStart); err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(file, limit))
	if err != nil {
		return nil, err
	}
	return raw, nil
}

func readChromiumLevelDBWAL(raw []byte) ([][]byte, error) {
	records, err := readChromiumLevelDBLogRecords(raw)
	if err != nil {
		return nil, err
	}
	result := make([][]byte, 0, len(records)*2)
	for _, record := range records {
		values, batchErr := readChromiumLevelDBWriteBatch(record)
		if batchErr != nil {
			// An application may be appending the final physical record while
			// this tail snapshot is taken. Keep every complete batch before
			// the damaged tail instead of rejecting the usable snapshot.
			break
		}
		result = append(result, values...)
	}
	return result, nil
}

func readChromiumLevelDBLogRecords(raw []byte) ([][]byte, error) {
	var records [][]byte
	var pending []byte
	for blockStart := 0; blockStart < len(raw); blockStart += levelDBLogBlockSize {
		blockEnd := min(len(raw), blockStart+levelDBLogBlockSize)
		position := blockStart
		for position+7 <= blockEnd {
			length := int(binary.LittleEndian.Uint16(raw[position+4 : position+6]))
			recordType := raw[position+6]
			position += 7
			if recordType == 0 && length == 0 {
				continue
			}
			if position+length > blockEnd {
				return records, nil
			}
			payload := raw[position : position+length]
			position += length
			switch recordType {
			case 1:
				records = append(records, append([]byte(nil), payload...))
			case 2:
				pending = append(pending[:0], payload...)
			case 3:
				pending = append(pending, payload...)
			case 4:
				pending = append(pending, payload...)
				records = append(records, append([]byte(nil), pending...))
				pending = pending[:0]
			default:
				return records, errors.New("unsupported LevelDB log record type")
			}
		}
	}
	// A fragmented tail is intentionally discarded; it is not yet a complete
	// application write at snapshot time.
	return records, nil
}

func readChromiumLevelDBWriteBatch(batch []byte) ([][]byte, error) {
	if len(batch) < 12 {
		return nil, errors.New("short LevelDB write batch")
	}
	count := binary.LittleEndian.Uint32(batch[8:12])
	if count > maxLocalConversationEntries {
		return nil, errors.New("oversized LevelDB write batch")
	}
	position := 12
	values := make([][]byte, 0, count)
	for index := uint32(0); index < count; index++ {
		if position >= len(batch) {
			return nil, errors.New("truncated LevelDB write batch")
		}
		tag := batch[position]
		position++
		keyLength, next, ok := readLocalVarint(batch, position)
		if !ok || keyLength > 64<<20 || next+int(keyLength) > len(batch) {
			return nil, errors.New("invalid LevelDB write key")
		}
		position = next + int(keyLength)
		if tag == 0 {
			continue
		}
		if tag != 1 {
			return nil, errors.New("unsupported LevelDB write tag")
		}
		valueLength, next, ok := readLocalVarint(batch, position)
		if !ok || valueLength > 64<<20 || next+int(valueLength) > len(batch) {
			return nil, errors.New("invalid LevelDB write value")
		}
		values = append(values, append([]byte(nil), batch[next:next+int(valueLength)]...))
		position = next + int(valueLength)
	}
	return values, nil
}

func scanChromiumIndexedDBTables(
	ctx context.Context,
	files []localIndexedDBFile,
	observe func([]byte),
) error {
	hasTable := false
	for _, file := range files {
		lower := strings.ToLower(file.name)
		if strings.HasSuffix(lower, ".ldb") || strings.HasSuffix(lower, ".sst") {
			hasTable = true
			break
		}
	}
	if !hasTable {
		return nil
	}
	snapshotDirectory, err := os.MkdirTemp("", "agenticguard-indexeddb-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(snapshotDirectory)
	if err := copyChromiumIndexedDBSnapshot(files, snapshotDirectory); err != nil {
		return err
	}
	database, err := leveldb.OpenFile(snapshotDirectory, &opt.Options{
		ReadOnly: true,
		Comparer: chromiumIndexedDBComparer{Comparer: comparer.DefaultComparer},
	})
	if err != nil {
		return err
	}
	defer database.Close()
	iterator := database.NewIterator(nil, nil)
	defer iterator.Release()
	count := 0
	for iterator.Next() {
		if count >= maxLocalConversationEntries {
			break
		}
		if count%256 == 0 && ctx.Err() != nil {
			return ctx.Err()
		}
		value := iterator.Value()
		observe(append([]byte(nil), value...))
		count++
	}
	return iterator.Error()
}

func copyChromiumIndexedDBSnapshot(files []localIndexedDBFile, destination string) error {
	// Tables are immutable once published. Copying them, CURRENT and the
	// manifest into a private directory prevents the live application from
	// blocking the read and prevents this collector from taking its LOCK.
	var total int64
	for _, file := range files {
		lower := strings.ToLower(file.name)
		if strings.HasSuffix(lower, ".log") {
			continue
		}
		total += file.size
		if total > maxLocalConversationDBBytes {
			return errors.New("IndexedDB snapshot exceeds size budget")
		}
		if err := copyLocalRegularFile(file.path, filepath.Join(destination, file.name), file.size); err != nil {
			return err
		}
	}
	entries, err := os.ReadDir(filepath.Dir(files[0].path))
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if name != "CURRENT" &&
			!strings.HasPrefix(name, "MANIFEST-") &&
			!strings.HasPrefix(name, "OPTIONS-") {
			continue
		}
		info, statErr := entry.Info()
		if statErr != nil || !info.Mode().IsRegular() || info.Size() > 4<<20 {
			continue
		}
		if err := copyLocalRegularFile(
			filepath.Join(filepath.Dir(files[0].path), name),
			filepath.Join(destination, name),
			info.Size(),
		); err != nil {
			return err
		}
	}
	return nil
}

func copyLocalRegularFile(source, destination string, expected int64) error {
	input, err := os.Open(source)
	if err != nil {
		return err
	}
	defer input.Close()
	output, err := os.OpenFile(destination, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	written, copyErr := io.Copy(output, io.LimitReader(input, expected+1))
	closeErr := output.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if written != expected {
		return errors.New("IndexedDB snapshot file changed while reading")
	}
	return nil
}

func readLocalVarint(raw []byte, offset int) (uint64, int, bool) {
	var value uint64
	for shift := uint(0); shift < 64; shift += 7 {
		if offset >= len(raw) {
			return 0, offset, false
		}
		next := raw[offset]
		offset++
		value |= uint64(next&0x7f) << shift
		if next&0x80 == 0 {
			return value, offset, true
		}
	}
	return 0, offset, false
}
