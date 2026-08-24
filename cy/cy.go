package cy

import (
	"crypto/mldsa"
	"fmt"
)

const (
	PrivateSize   = mldsa.PrivateKeySize
	PublicSize    = mldsa.MLDSA87PublicKeySize
	SignatureSize = mldsa.MLDSA87SignatureSize
)

func J() (private, public []byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%v", r)
		}
	}()
	var pk *mldsa.PrivateKey
	pk, err = mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return
	}
	private = pk.Bytes()
	public = pk.PublicKey().Bytes()
	return
}

func C(message, private []byte) (signature []byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%v", r)
		}
	}()
	var pk *mldsa.PrivateKey
	pk, err = mldsa.NewPrivateKey(mldsa.MLDSA87(), private)
	if err != nil {
		return
	}
	signature, err = pk.Sign(nil, message, nil)
	return
}

func Y(message, public, signature []byte) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%v", r)
		}
	}()
	var pk *mldsa.PublicKey
	pk, err = mldsa.NewPublicKey(mldsa.MLDSA87(), public)
	if err != nil {
		return
	}
	err = mldsa.Verify(pk, message, signature, &mldsa.Options{})
	return
}
