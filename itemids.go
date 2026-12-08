package main

import "encoding/json"

// itemIDs is item-ids.json: for each "account UUID/vault UUID", the UUID of
// the one item with a title ffsop was asked for. Titles are names, not
// secrets, but private, so the file is 0600 with the rest; it holds no
// values. An entry is only a guess, checked against the item's decrypted
// title before use.
var itemIDs map[string]map[string]string

func loadItemIDs() map[string]map[string]string {
	if itemIDs == nil {
		if data, err := readDataFile(itemIDsFile); err == nil {
			json.Unmarshal(data, &itemIDs) // a damaged file is an empty cache
		}
		if itemIDs == nil {
			itemIDs = map[string]map[string]string{}
		}
	}
	return itemIDs
}

func itemID(vault, title string) string { return loadItemIDs()[vault][title] }

// setItemID records title's item in vault, or with id "" forgets it. The file
// is only a cache: failing to write it fails nothing.
func setItemID(vault, title, id string) {
	ids := loadItemIDs()
	if ids[vault][title] == id {
		return
	}
	if id == "" {
		delete(ids[vault], title)
	} else {
		if ids[vault] == nil {
			ids[vault] = map[string]string{}
		}
		ids[vault][title] = id
	}
	if data, err := json.Marshal(ids); err == nil {
		writeDataFile(itemIDsFile, data)
	}
}
