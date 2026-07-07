package migrations

import (
	"github.com/pocketbase/pocketbase/core"
	m "github.com/pocketbase/pocketbase/migrations"
	"github.com/pocketbase/pocketbase/tools/types"
)

func init() {
	// Named so it sorts (and therefore runs) after "initial" and "relays".
	m.Register(upDevices, downDevices, "vaults_devices")
}

func upDevices(app core.App) error {
	usersCol, err := app.FindCollectionByNameOrId("users")
	if err != nil {
		return err
	}

	devicesCol, err := createDevicesCollection(app, usersCol.Id)
	if err != nil {
		return err
	}

	return createVaultsCollection(app, devicesCol.Id, usersCol.Id)
}

func downDevices(app core.App) error {
	for _, name := range []string{"vaults", "devices"} {
		col, err := app.FindCollectionByNameOrId(name)
		if err != nil {
			return err
		}
		if err := app.Delete(col); err != nil {
			return err
		}
	}
	return nil
}

// createDevicesCollection creates the devices collection. The plugin's
// DeviceManager registers each install with a client-generated 15-char
// PocketBase-style id and keeps the record updated with the platform name.
func createDevicesCollection(app core.App, usersId string) (*core.Collection, error) {
	if existing, err := app.FindCollectionByNameOrId("devices"); err == nil {
		return existing, nil
	}

	col := core.NewBaseCollection("devices")

	ownerRule := "@request.auth.id != '' && user = @request.auth.id"
	col.ListRule = types.Pointer(ownerRule)
	col.ViewRule = types.Pointer(ownerRule)
	col.CreateRule = types.Pointer(ownerRule)
	col.UpdateRule = types.Pointer(ownerRule)
	col.DeleteRule = types.Pointer(ownerRule)

	col.Fields.Add(
		&core.TextField{Name: "name"},
		&core.TextField{Name: "platform"},
		&core.RelationField{Name: "user", CollectionId: usersId, MaxSelect: 1, Required: true},
	)

	if err := app.Save(col); err != nil {
		return nil, err
	}
	return col, nil
}

// createVaultsCollection creates the vaults collection. The plugin registers
// each vault under Obsidian's appId, which is not a standard 15-char
// PocketBase id, so the id field length limits are relaxed.
func createVaultsCollection(app core.App, devicesId, usersId string) error {
	if _, err := app.FindCollectionByNameOrId("vaults"); err == nil {
		return nil
	}

	col := core.NewBaseCollection("vaults")

	ownerRule := "@request.auth.id != '' && user = @request.auth.id"
	col.ListRule = types.Pointer(ownerRule)
	col.ViewRule = types.Pointer(ownerRule)
	col.CreateRule = types.Pointer(ownerRule)
	col.UpdateRule = types.Pointer(ownerRule)
	col.DeleteRule = types.Pointer(ownerRule)

	col.Fields.Add(
		&core.RelationField{Name: "device", CollectionId: devicesId, MaxSelect: 1},
		&core.RelationField{Name: "user", CollectionId: usersId, MaxSelect: 1, Required: true},
	)

	if idField, ok := col.Fields.GetByName("id").(*core.TextField); ok {
		idField.Min = 10
		idField.Max = 64
	}

	if err := app.Save(col); err != nil {
		return err
	}
	return nil
}
