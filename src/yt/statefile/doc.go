// Package statefile replaces one local state file at a time: keys,
// trust.json, the peer cache, the endpoint sequence and the resolv.conf
// backup.
//
// Write creates a temporary file in the same directory with the final mode,
// syncs it, renames it over the target and syncs the directory, so a crash
// leaves either the old or the new content, never a partial file, and the
// file has its final mode before any data is written. Renaming replaces a
// symbolic link at the path instead of writing through it.
package statefile
