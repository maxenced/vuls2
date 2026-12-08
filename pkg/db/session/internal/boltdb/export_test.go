package boltdb

import "go.etcd.io/bbolt"

type VulnerabilityRoot vulnerabilityRoot

func (c *Connection) Conn() *bbolt.DB {
	return c.conn
}

func (c *Connection) Overlay() *bbolt.DB {
	return c.overlay
}

// SetAfterMirror has fn fail a write transaction of Update after the overlay
// took the write.
func (c *Connection) SetAfterMirror(fn func() error) {
	c.afterMirror = fn
}
