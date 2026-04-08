package cfrpdetector

import (
	"fmt"
	"testing"
	"time"
)

func TestFastDetect(t *testing.T) {
	detect, err := FastDetect("154.17.2.51", 443, "www.shopify.com", true, time.Second*2)
	if err != nil {
		fmt.Println(err, detect)
	}
	t.Log(detect)

}
