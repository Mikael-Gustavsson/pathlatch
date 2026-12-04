// Command pathlatch serves selected files over SFTP according to a rules
// file. See the README for details.
package main

import (
	"os"

	"github.com/Mikael-Gustavsson/pathlatch/internal/cli"
)

func main() {
	os.Exit(cli.Run(os.Args[1:], os.Stdout, os.Stderr))
}
