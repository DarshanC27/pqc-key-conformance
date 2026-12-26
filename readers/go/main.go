// Go reader: crypto/x509, crypto/mldsa and nothing else.
//
// Request: 4-byte big-endian length, 1 kind byte (0 who are you, 1 private key, 2 public key, 3 certificate), the file.
// Answer: one line of JSON.
package main

import (
	"bufio"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"runtime"
	"strings"
)

type answer struct {
	Verdict string `json:"verdict"`
	Step    string `json:"step"`
	Alg     string `json:"alg"`
	FP      string `json:"fp"`
	Pair    *bool  `json:"pair"`
	Rest    int    `json:"rest"`
	Error   string `json:"error"`
}

var message = []byte("pqc-key-conformance")

// refuse tells "this kind of file is not supported" apart from "this file is wrong", in the library's own words.
func refuse(step string, err error) answer {
	text := err.Error()
	verdict := "reject"
	for _, words := range []string{"not supported", "unsupported", "unknown algorithm", "unknown public key algorithm", "algorithm unimplemented"} {
		if strings.Contains(text, words) {
			verdict = "unsupported"
		}
	}
	return answer{Verdict: verdict, Step: step, Error: text}
}

func public(pub *mldsa.PublicKey) answer {
	sum := sha256.Sum256(pub.Bytes())
	return answer{Verdict: "accept", Step: "done", Alg: pub.Parameters().String(), FP: hex.EncodeToString(sum[:])}
}

func judge(kind byte, file []byte) (a answer) {
	defer func() {
		if r := recover(); r != nil {
			a = answer{Verdict: "no_answer", Step: a.Step, Error: fmt.Sprintf("crashed: %v", r)}
		}
	}()
	switch kind {
	case 1:
		key, err := x509.ParsePKCS8PrivateKey(file)
		if err != nil {
			return refuse("load", err)
		}
		priv, ok := key.(*mldsa.PrivateKey)
		if !ok {
			return refuse("load", fmt.Errorf("unsupported key type %T", key))
		}
		a = public(priv.PublicKey())
		sig, err := priv.Sign(nil, message, nil)
		if err != nil {
			return refuse("use", err)
		}
		good := mldsa.Verify(priv.PublicKey(), message, sig, nil) == nil
		a.Pair = &good
		return a
	case 2:
		key, err := x509.ParsePKIXPublicKey(file)
		if err != nil {
			return refuse("load", err)
		}
		pub, ok := key.(*mldsa.PublicKey)
		if !ok {
			return refuse("load", fmt.Errorf("unsupported key type %T", key))
		}
		a = public(pub)
		if mldsa.Verify(pub, message, make([]byte, pub.Parameters().SignatureSize()), nil) == nil {
			a.Error = "a signature of zeros was accepted"
		}
		return a
	case 3:
		cert, err := x509.ParseCertificate(file)
		if err != nil {
			return refuse("load", err)
		}
		pub, ok := cert.PublicKey.(*mldsa.PublicKey)
		if !ok {
			return refuse("load", errors.New("the certificate was read, but its public key has an unknown public key algorithm"))
		}
		a = public(pub)
		if err := cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature); err != nil {
			b := refuse("use", err)
			b.Alg, b.FP = a.Alg, a.FP
			return b
		}
		good := true
		a.Pair = &good
		return a
	}
	return answer{Verdict: "unsupported", Step: "load", Error: "unknown kind of file"}
}

func serve(conn net.Conn) {
	defer conn.Close()
	in := bufio.NewReader(conn)
	head := make([]byte, 5)
	for {
		if _, err := io.ReadFull(in, head); err != nil {
			return
		}
		size := binary.BigEndian.Uint32(head)
		if size > 1<<20 {
			return
		}
		file := make([]byte, size)
		if _, err := io.ReadFull(in, file); err != nil {
			return
		}
		var out []byte
		if head[4] == 0 {
			out, _ = json.Marshal(map[string]string{"library": "Go crypto/x509", "version": strings.TrimPrefix(runtime.Version(), "go")})
		} else {
			out, _ = json.Marshal(judge(head[4], file))
		}
		if _, err := conn.Write(append(out, '\n')); err != nil {
			return
		}
	}
}

func main() {
	l, err := net.Listen("tcp", ":7000")
	if err != nil {
		log.Fatal(err)
	}
	for {
		if conn, err := l.Accept(); err == nil {
			go serve(conn)
		}
	}
}
