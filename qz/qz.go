package qz

import (
	"crypto/mlkem"
	"fmt"
)

const (
	PrivateSize    = mlkem.SeedSize
	PublicSize     = mlkem.EncapsulationKeySize1024
	CiphertextSize = mlkem.CiphertextSize1024
	SharedSize     = mlkem.SharedKeySize
)

func Q() (private, public []byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%v", r)
		}
	}()
	var dk *mlkem.DecapsulationKey1024
	dk, err = mlkem.GenerateKey1024()
	if err != nil {
		return
	}
	private = dk.Bytes()
	public = dk.EncapsulationKey().Bytes()
	return
}

func Z(private []byte) (public []byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%v", r)
		}
	}()
	var dk *mlkem.DecapsulationKey1024
	dk, err = mlkem.NewDecapsulationKey1024(private)
	if err != nil {
		return
	}
	public = dk.EncapsulationKey().Bytes()
	return
}

func E(public []byte) (shared, ciphertext []byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%v", r)
		}
	}()
	var ek *mlkem.EncapsulationKey1024
	ek, err = mlkem.NewEncapsulationKey1024(public)
	if err != nil {
		return
	}
	shared, ciphertext = ek.Encapsulate()
	return
}

func D(private, ciphertext []byte) (shared []byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%v", r)
		}
	}()
	var dk *mlkem.DecapsulationKey1024
	dk, err = mlkem.NewDecapsulationKey1024(private)
	if err != nil {
		return
	}
	shared, err = dk.Decapsulate(ciphertext)
	return
}
