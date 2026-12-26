// repro reads one file with Go's own crypto/x509 and prints what it says. Usage: repro private|public|cert < file.der
package main

import (
	"crypto/x509"
	"fmt"
	"io"
	"os"
)

func main() {
	file, _ := io.ReadAll(os.Stdin)
	var err error
	switch os.Args[1] {
	case "private":
		_, err = x509.ParsePKCS8PrivateKey(file)
	case "public":
		_, err = x509.ParsePKIXPublicKey(file)
	case "cert":
		var c *x509.Certificate
		if c, err = x509.ParseCertificate(file); err == nil {
			err = c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature)
		}
	}
	if err != nil {
		fmt.Println("refused:", err)
		os.Exit(1)
	}
	fmt.Println("accepted")
}
