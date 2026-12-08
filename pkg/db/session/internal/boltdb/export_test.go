package boltdb

import "go.etcd.io/bbolt"

type VulnerabilityRoot vulnerabilityRoot

func (c *Connection) Conn() *bbolt.DB {
	return c.conn
}

// SetAfterWrite has fn fail a write transaction of Update.
func (c *Connection) SetAfterWrite(fn func() error) {
	c.afterWrite = fn
}
