package qz

import (
	"crypto/mlkem"
	"fmt"
)

func Q() (private, public []byte, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%v", r)
		}
	}()
	var dk *mlkem.DecapsulationKey768
	dk, err = mlkem.GenerateKey768()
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
	var dk *mlkem.DecapsulationKey768
	dk, err = mlkem.NewDecapsulationKey768(private)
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
	var ek *mlkem.EncapsulationKey768
	ek, err = mlkem.NewEncapsulationKey768(public)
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
	var dk *mlkem.DecapsulationKey768
	dk, err = mlkem.NewDecapsulationKey768(private)
	if err != nil {
		return
	}
	shared, err = dk.Decapsulate(ciphertext)
	return
}
