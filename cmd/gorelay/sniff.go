package main

import (
	"bytes"
	"encoding/binary"
	"net"
	"strings"
)

func sniffHostname(buf []byte) (host string, proto string, ok bool) {
	if h, ok := sniffTLSClientHello(buf); ok {
		return h, "tls", true
	}
	if h, ok := sniffHTTPHost(buf); ok {
		return h, "http", true
	}
	return "", "", false
}

func sniffTLSClientHello(buf []byte) (string, bool) {
	if len(buf) < 5 || buf[0] != 0x16 {
		return "", false
	}
	recLen := int(binary.BigEndian.Uint16(buf[3:5]))
	if recLen < 4 || len(buf) < 5+recLen {
		return "", false
	}
	body := buf[5 : 5+recLen]

	if len(body) < 4 || body[0] != 0x01 {
		return "", false
	}
	hsLen := int(body[1])<<16 | int(body[2])<<8 | int(body[3])
	if 4+hsLen > len(body) {
		return "", false
	}
	ch := body[4 : 4+hsLen]

	if len(ch) < 34 {
		return "", false
	}
	p := 34
	sidLen := int(ch[p])
	p += 1 + sidLen
	if p+2 > len(ch) {
		return "", false
	}
	csLen := int(binary.BigEndian.Uint16(ch[p : p+2]))
	p += 2 + csLen
	if p+1 > len(ch) {
		return "", false
	}
	compLen := int(ch[p])
	p += 1 + compLen
	if p+2 > len(ch) {
		return "", false
	}
	extLen := int(binary.BigEndian.Uint16(ch[p : p+2]))
	p += 2
	if p+extLen > len(ch) {
		return "", false
	}
	exts := ch[p : p+extLen]

	for len(exts) >= 4 {
		extType := binary.BigEndian.Uint16(exts[0:2])
		extDataLen := int(binary.BigEndian.Uint16(exts[2:4]))
		if 4+extDataLen > len(exts) {
			return "", false
		}
		extData := exts[4 : 4+extDataLen]
		exts = exts[4+extDataLen:]

		if extType != 0 {
			continue
		}
		if len(extData) < 2 {
			return "", false
		}
		listLen := int(binary.BigEndian.Uint16(extData[0:2]))
		if 2+listLen > len(extData) {
			return "", false
		}
		list := extData[2 : 2+listLen]
		for len(list) >= 3 {
			nameType := list[0]
			nameLen := int(binary.BigEndian.Uint16(list[1:3]))
			if 3+nameLen > len(list) {
				return "", false
			}
			if nameType == 0 {
				return string(list[3 : 3+nameLen]), true
			}
			list = list[3+nameLen:]
		}
	}
	return "", false
}

func sniffHTTPHost(buf []byte) (string, bool) {
	if len(buf) < 16 {
		return "", false
	}
	if buf[0] < 'A' || buf[0] > 'Z' {
		return "", false
	}
	eol := bytes.Index(buf, []byte("\r\n"))
	if eol < 0 || eol > 8192 {
		return "", false
	}
	if !bytes.Contains(buf[:eol], []byte(" HTTP/")) {
		return "", false
	}
	rest := buf[eol+2:]
	for {
		next := bytes.Index(rest, []byte("\r\n"))
		if next <= 0 {
			return "", false
		}
		line := rest[:next]
		if len(line) >= 5 &&
			(line[0]|0x20) == 'h' &&
			(line[1]|0x20) == 'o' &&
			(line[2]|0x20) == 's' &&
			(line[3]|0x20) == 't' &&
			line[4] == ':' {
			val := strings.TrimSpace(string(line[5:]))
			if val != "" {
				return val, true
			}
		}
		rest = rest[next+2:]
	}
}

type peekedConn struct {
	net.Conn
	peeked []byte
}

func (c *peekedConn) Read(p []byte) (int, error) {
	if len(c.peeked) > 0 {
		n := copy(p, c.peeked)
		c.peeked = c.peeked[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}
