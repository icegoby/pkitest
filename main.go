package main

import (
    "crypto"
    "src-soft.com/hmorioka/debug"
    "os"
    "encoding/pem"
    "crypto/rand"
    "crypto/rsa"
    "crypto/sha256"
    "time"
    "crypto/x509"
)

type Cert struct {
    Type    string
    Name    string
    Fname   string
    Buf     []byte
    Raw     []byte
    Block   *pem.Block
    Cert    *x509.Certificate
    Key     *rsa.PrivateKey
}

const (
    AP_PEM = iota
    AP_DER
    CA_PEM
    CA2_PEM
    KEY
)

const MSG_LEN = 1280

func main() {
    var certs = []Cert{
        {
            Type: "PEM",
            Name: "AP PEM",
            Fname: "/home/hmorioka/tmp/certs/cert.pem",
        },
        {
            Type: "DER",
            Name: "AP DER",
            Fname: "/home/hmorioka/tmp/certs/cert.der",
        },
        {
            Type: "PEM",
            Name: "CA PEM",
            Fname: "/home/hmorioka/tmp/certs/cacerts/cacert.pem",
        },
        {
            Type: "PEM",
            Name: "CA2 PEM",
            Fname: "/home/hmorioka/tmp/demoCA/cacert.pem",
        },
        {
            Type: "PRIVKEY",
            Name: "AP PRIV KEY",
            Fname: "/home/hmorioka/shuttle2-keys/key.pem",
        },
    }

    for i := range(certs) {
        cert := &certs[i]
        debug.LPrintf("%v", cert.Name)

        file, err := os.Open(cert.Fname)
        if err != nil {
            panic(err)
        }
        defer file.Close()
        buf := make([]byte, 8192)
        n, err := file.Read(buf)
        if err != nil {
            panic(err)
        }
        cert.Buf = buf[:n]

        if cert.Type == "PEM" || cert.Type == "PRIVKEY" {
            block, _ := pem.Decode(buf[:n])
            if block == nil {
                debug.LPrintf("block == nil")
                continue
            }
            cert.Block = block
            cert.Raw = block.Bytes
        } else {
            cert.Raw = cert.Buf
        }
        if cert.Type != "PRIVKEY" {
            decoded, err := x509.ParseCertificate(cert.Raw)
            if err != nil {
                panic(err)
            }
            debug.LPrintf("cert %+v", decoded)
            cert.Cert = decoded
        } else {
            decrypted, err := x509.DecryptPEMBlock(cert.Block, []byte("shuttle2"))
            if err != nil {
                panic(err)
            }
            debug.LPrintf("decrypted %v %v", len(decrypted), decrypted)
            privkey, err := x509.ParsePKCS1PrivateKey(decrypted)
            if err != nil {
                panic(err)
            }
            debug.LPrintf("PKCS1 %+v", privkey)
            cert.Key = privkey
        }
    }

    start := time.Now()
    for i := 0; i < 1000; i++ {
        err := certs[AP_PEM].Cert.CheckSignatureFrom(certs[CA_PEM].Cert)
        if err != nil {
            debug.LPrintf("AP PEM check (CA_PEM) %v", err)
        }
    }
    debug.LPrintf("1000 verification takes %v", time.Now().Sub(start))
    err := certs[AP_PEM].Cert.CheckSignatureFrom(certs[CA2_PEM].Cert)
    debug.LPrintf("AP PEM check (CA2_PEM) %v", err)

    plain := make([]byte, MSG_LEN)
    n, err := rand.Read(plain)
    if err!= nil {
        debug.LPrintf("%v", err)
        panic(err)
    }
    if n != MSG_LEN {
        debug.LPrintf("plain len error (%v %v)", n, MSG_LEN)
        return
    }

    hash := sha256.Sum256(plain)
    sign, err := certs[KEY].Key.Sign(rand.Reader, hash[:], crypto.SHA256)
    if err != nil {
        debug.LPrintf("%v", err)
        panic(err)
    }
    debug.LPrintf("hash %v", hash[:])
    debug.LPrintf("sign %v", sign)

    err = certs[AP_DER].Cert.CheckSignature(x509.SHA256WithRSA, plain, sign)
    if err != nil {
        debug.LPrintf("%v", err)
        panic(err)
    }

    debug.LPrintf("success")
}
