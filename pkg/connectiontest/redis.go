package connectiontest

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// Redis is an in-process stand-in that keeps the values of SET and answers GET. It ignores expiry and
// records the commands and the seconds each SET asked for.
type Redis struct {
	listener net.Listener
	mu       sync.Mutex
	commands []string
	failing  bool
	open     int
	silent   bool
	ttls     map[string]string
	values   map[string]string
}

// NewRedis listens on 127.0.0.1 until the test ends.
func NewRedis(t *testing.T) *Redis {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	server := &Redis{listener: listener, ttls: map[string]string{}, values: map[string]string{}}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			go server.serve(conn)
		}
	}()
	return server
}

// Addr is the host:port to configure on the leg under test.
func (r *Redis) Addr() string {
	return r.listener.Addr().String()
}

// SetFailing makes every later command get an error reply, or a normal one again.
func (r *Redis) SetFailing(failing bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failing = failing
}

// SetSilent makes every later command stay without a reply.
func (r *Redis) SetSilent() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.silent = true
}

// Commands are the commands that arrived, each with its arguments separated by spaces.
func (r *Redis) Commands() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.commands...)
}

// OpenConnections is how many clients are connected.
func (r *Redis) OpenConnections() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.open
}

// addOpen counts a connection that opened (1) or closed (-1).
func (r *Redis) addOpen(delta int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.open += delta
}

// Entries is a copy of the stored values by key.
func (r *Redis) Entries() map[string]string {
	r.mu.Lock()
	defer r.mu.Unlock()
	entries := make(map[string]string, len(r.values))
	for key, value := range r.values {
		entries[key] = value
	}
	return entries
}

// TTL is the EX seconds the last SET of key asked for.
func (r *Redis) TTL(key string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.ttls[key]
}

// serve answers the commands of one connection.
func (r *Redis) serve(conn net.Conn) {
	r.addOpen(1)
	defer func() {
		_ = conn.Close()
		r.addOpen(-1)
	}()
	reader := bufio.NewReader(conn)
	for {
		args, err := readCommand(reader)
		if err != nil {
			return
		}
		if _, err = io.WriteString(conn, r.reply(args)); err != nil {
			return
		}
	}
}

// reply runs one command and returns its RESP answer.
func (r *Redis) reply(args []string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.commands = append(r.commands, strings.Join(args, " "))
	if r.silent {
		return ""
	}
	if r.failing {
		return "-ERR failing on purpose\r\n"
	}
	switch {
	case len(args) == 2 && strings.EqualFold(args[0], "GET"):
		value, found := r.values[args[1]]
		if !found {
			return "$-1\r\n"
		}
		return fmt.Sprintf("$%d\r\n%s\r\n", len(value), value)
	case len(args) == 5 && strings.EqualFold(args[0], "SET"):
		r.values[args[1]] = args[2]
		r.ttls[args[1]] = args[4]
	}
	return "+OK\r\n"
}

// readCommand reads one RESP array of bulk strings.
func readCommand(reader *bufio.Reader) ([]string, error) {
	count, err := readLength(reader)
	if err != nil {
		return nil, err
	}
	args := make([]string, 0, count)
	for range count {
		length, lengthErr := readLength(reader)
		if lengthErr != nil {
			return nil, lengthErr
		}
		arg := make([]byte, length+2)
		if _, err = io.ReadFull(reader, arg); err != nil {
			return nil, err
		}
		args = append(args, string(arg[:length]))
	}
	return args, nil
}

// readLength reads the number of a "*<n>" or "$<n>" line.
func readLength(reader *bufio.Reader) (int, error) {
	line, err := reader.ReadString('\n')
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(strings.TrimLeft(line, "*$")))
}
