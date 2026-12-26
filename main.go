package main

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

func FetchJSON(URL string, manifest any) (err error) {
	req, err := http.Get(URL)
	if err != nil {
		fmt.Println(err)
		return err
	}
	defer req.Body.Close()
	return json.NewDecoder(req.Body).Decode(manifest)
}
func IsLibraryAllowed(rules []Rule) bool {
	if len(rules) == 0 {
		return true
	}
	CurrentOS := runtime.GOOS
	if CurrentOS == "darwin" {
		CurrentOS = "osx"
	}
	IsAllowed := false
	for _, v := range rules {
		if v.OS.Name == CurrentOS || v.OS.Name == "" {
			switch v.Action {
			case "allow":
				IsAllowed = true
			case "disallow":
				IsAllowed = false
			}
		}
	}
	return IsAllowed
}
func DownloadFile(FilePath string, URL string, SHA string) error {
	if CheckSHA(FilePath, SHA) {
		return nil
	}
	DirPath := filepath.Dir(FilePath)
	TempPath := FilePath + ".tmp"

	if err := os.MkdirAll(DirPath, 0755); err != nil {
		return err
	}

	resp, err := http.Get(URL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("Error status code:%d", resp.StatusCode)
	}

	file, err := os.Create(TempPath)
	if err != nil {
		return err
	}
	defer os.Remove(TempPath)
	defer file.Close()

	s := sha1.New()
	Writer := io.MultiWriter(s, file) // тут мульти вратер задолбал терять
	if _, err := io.Copy(Writer, resp.Body); err != nil {
		return err
	}

	if err := file.Close(); err != nil {
		return err
	}

	SHAasString := hex.EncodeToString(s.Sum(nil))
	if SHAasString != SHA {
		return fmt.Errorf("Error %s Not Equal %s ", SHAasString, SHA)
	} else {
		if err := os.Rename(TempPath, FilePath); err != nil {
			return err
		}
	}
	return nil
}
func CheckSHA(FilePath string, SHA string) bool {
	file, err := os.Open(FilePath)
	if err != nil {
		return false
	}
	defer file.Close()

	s := sha1.New()
	if _, err := io.Copy(s, file); err != nil {
		return false
	}

	StringSHA := hex.EncodeToString(s.Sum(nil))
	if StringSHA == SHA {
		return true
	}
	return false
}
func main() {
	var manifest VersionsManifest
	if err := FetchJSON("https://piston-meta.mojang.com/mc/game/version_manifest_v2.json", &manifest); err != nil {
		fmt.Println(err)
		return
	}
	target := "26.3"
	if target == "latest" {
		target = manifest.Latest.Release
	}
	targetURL := ""
	for _, v := range manifest.Versions {
		if v.Ver == target {
			targetURL = v.URL
			break
		}
	}
	if targetURL == "" {
		fmt.Print("Version not found")
		return
	}
	var targetmanifest TargetManifest //блять мне стоит быть более креативным по выбору назвний иначе я с ума сойду так
	if err := FetchJSON(targetURL, &targetmanifest); err != nil {
		fmt.Println(err)
		return
	}

	Queue := make(chan bool, 20)
	var wg sync.WaitGroup
	for _, lib := range targetmanifest.Library {
		if !IsLibraryAllowed(lib.Rules) {
			continue
		}
		a := lib.Downloads.Artifact
		if a.URL == "" {
			continue
		}
		LibDestanation := filepath.Join("libraries", a.Path)
		wg.Add(1)
		Queue <- true
		go func(dest, url, sha string) {
			defer wg.Done()
			defer func() { <-Queue }()
			var onfault error
			for c := 1; c <= 3; c++ {
				err := DownloadFile(dest, url, sha)
				if err != nil {
					onfault = err
					fmt.Println(err)
				} else {
					onfault = nil
					break
				}
				if c < 3 {
					time.Sleep(time.Second * time.Duration(c) * time.Duration(c)) //растет экспонанциально не баг а фича
				}
			}
			if onfault != nil {
				fmt.Println(onfault)
				os.Exit(1)
			}

		}(LibDestanation, a.URL, a.SHA)
	}
	wg.Wait()
	ClientURL := targetmanifest.Downloads.Client.URL
	ClientSHA := targetmanifest.Downloads.Client.SHA
	var onfault error
	for c := 1; c <= 3; c++ {
		err := DownloadFile(filepath.Join("versions", target+".jar"), ClientURL, ClientSHA)
		if err != nil {
			fmt.Println(err)
			onfault = err
		} else {
			onfault = nil
			break
		}
		if c < 3 {
			time.Sleep(time.Second * time.Duration(c) * time.Duration(c))
		}
	}
	if onfault != nil {
		fmt.Println(onfault)
		return
	}
	var LibsList []string
	for _, lib := range targetmanifest.Library {
		if !IsLibraryAllowed(lib.Rules) {
			continue
		}
		LibsList = append(LibsList, filepath.Join("libraries", lib.Downloads.Artifact.Path))
	}
	LibsList = append(LibsList, filepath.Join("versions", target+".jar"))
	classpath := strings.Join(LibsList, string(os.PathListSeparator))
	args := []string{
		// 1. Для Java:
		"-cp", classpath,

		// 2. Главный класс:
		targetmanifest.MainClass,

		// 3. Для самой игры:
		"--username", "EskerSt",
		"--version", target,
		"--gameDir", ".",
		"--assetsDir", "assets",
		"--assetIndex", targetmanifest.AssetIndex.ID,
		"--uuid", "00000000-0000-0000-0000-000000000000",
		"--accessToken", "0",
		"--userType", "legacy",
		"--versionType", "release",
	}
	cmd := exec.Command("java", args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		fmt.Println("Ошибка запуска:", err)
	}
	fmt.Println("успех")
}
