//go:build !linux

package protection

func InspectVault(string) (VaultInventory, error) { return VaultInventory{}, ErrVault }

func InitializeVault(string) error               { return ErrVault }
func RotateVault(string) error                   { return ErrVault }
func RetireVault(string, string) error           { return ErrVault }
func RecoverVault(string, string) error          { return ErrVault }
func VaultStatus(string) (VaultState, error)     { return VaultState{}, ErrVault }
func SelectVault(string) (VaultSelection, error) { return VaultSelection{}, ErrVault }
func VaultKeys(string) ([][]byte, error)         { return nil, ErrVault }
func VaultKeyID([]byte) (string, error)          { return "", ErrVault }
