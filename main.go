package main

import (
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

var standart_http = &http.Client{
	Transport: &http.Transport{
		// 1. Сколько ждать самого подключения по сети (TCP)
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,

		// 2. Лимиты переиспользуемых соединений (для твоих 20 горутин)
		MaxIdleConns:        100,
		MaxIdleConnsPerHost: 50,
		IdleConnTimeout:     90 * time.Second,

		// 3. Таймауты на рукопожатие и ожидание ответа сервера
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
	},
	// Общий Timeout не ставим (по умолчанию 0), чтобы большой client.jar не обрывался
}

func FetchJSON(URL string, manifest any, CacheFile string) error {
	req, err := standart_http.Get(URL)
	if err == nil && req.StatusCode == http.StatusOK {
		defer req.Body.Close()
		fmt.Printf("Status Code %s Downloading new manifest", req.Status)
		if err := os.MkdirAll(filepath.Dir(CacheFile), 0755); err != nil {
			fmt.Printf("error in creting directoriy %v", err)
			return err
		}
		file, err := os.Create(CacheFile)
		if err != nil {
			fmt.Printf("error in creting file %v", err)
			return err
		}
		defer file.Close()
		tee := io.TeeReader(req.Body, file)
		return json.NewDecoder(tee).Decode(manifest)
	}
	if req != nil {
		req.Body.Close()
	}
	fmt.Printf("Tring to Use Cache Error:%v", err)
	file, err := os.Open(CacheFile)
	if err != nil {
		fmt.Printf("error in opening cache %v", err)
		return err
	}
	defer file.Close()
	cache, err := io.ReadAll(file)
	if err != nil {
		fmt.Printf("error in reading cache %v", err)
		return err
	}
	return json.Unmarshal(cache, manifest)
}
func IsLibraryAllowed(rules []Rule) bool {
	if len(rules) == 0 {
		return true
	}
	CurrentOS := runtime.GOOS
	if CurrentOS == "darwin" {
		CurrentOS = "osx"
	}
	var CurrentARCH string
	switch runtime.GOARCH {
	case "amd64":
		CurrentARCH = "x86_64"
	case "arm64":
		CurrentARCH = "arm64"
	default:
		fmt.Println("Unsupported Archicecture " + runtime.GOARCH)
		return false
	}
	IsAllowed := false
	for _, v := range rules {
		if v.OS.Name == CurrentOS || v.OS.Name == "" {
			if v.OS.ARCH == "" || v.OS.ARCH == CurrentARCH {
				switch v.Action {
				case "allow":
					IsAllowed = true
				case "disallow":
					IsAllowed = false
				}
			}
		}
	}
	return IsAllowed
}
func DownloadFile(FilePath string, URL string, SHA string) error {
	return UniversalDownloadFile(FilePath, URL, SHA, 1)
}
func UniversalDownloadFile(FilePath string, URL string, SHA string, SHAversion int) error {
	var s hash.Hash
	switch SHAversion {
	case 1:
		s = sha1.New()
	case 256:
		s = sha256.New()
	case 512:
		s = sha512.New()
	default:
		return fmt.Errorf("Not Supported SHA version")
	}
	if UniversalCheckSHA(FilePath, SHA, SHAversion) {
		return nil
	}
	DirPath := filepath.Dir(FilePath)
	TempPath := FilePath + ".tmp"

	if err := os.MkdirAll(DirPath, 0755); err != nil {
		return err
	}

	resp, err := standart_http.Get(URL)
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

	Writer := io.MultiWriter(s, file) // тут мульти вратер задолбал терять
	if _, err := io.Copy(Writer, resp.Body); err != nil {
		return err
	}

	if err := file.Close(); err != nil {
		return err
	}

	SHAasString := hex.EncodeToString(s.Sum(nil))
	if !strings.EqualFold(SHAasString, SHA) {
		return fmt.Errorf("Error %s Not Equal %s ", SHAasString, SHA)
	} else {
		if err := os.Rename(TempPath, FilePath); err != nil {
			return err
		}
	}
	return nil
}

func CheckSHA(FilePath string, SHA string) bool {
	return UniversalCheckSHA(FilePath, SHA, 1)
}
func CheckSHA256(FilePath string, SHA string) bool {
	return UniversalCheckSHA(FilePath, SHA, 256)
}
func UniversalCheckSHA(FilePath string, SHA string, version int) bool {
	var s hash.Hash
	switch version {
	case 1:
		s = sha1.New()
	case 256:
		s = sha256.New()
	case 512:
		s = sha512.New()
	default:
		return false
	}
	file, err := os.Open(FilePath)
	if err != nil {
		return false
	}
	defer file.Close()

	if _, err := io.Copy(s, file); err != nil {
		return false
	}

	StringSHA := hex.EncodeToString(s.Sum(nil))
	return strings.EqualFold(StringSHA, SHA)
}
func GetJavaFlags(manifest TargetManifest) ([]string, error) {
	var args []string
	if len(manifest.Flags.JVM) < 1 {
		return args, fmt.Errorf("Err manifest empty")
	}
	for _, v := range manifest.Flags.JVM {
		var s string
		var tempargs []string
		var argumententry ArgumentEntry
		err := json.Unmarshal(v, &s)
		if err == nil {
			if len(s) > 0 {
				args = append(args, s)
			}
			continue
		}
		err = json.Unmarshal(v, &argumententry)
		if err != nil {
			return args, err
		}
		if !IsLibraryAllowed(argumententry.Rules) {
			continue
		}
		err = json.Unmarshal(argumententry.Value, &s)
		if err == nil {
			if len(s) > 0 {
				args = append(args, s)
			}
			continue
		}
		err = json.Unmarshal(argumententry.Value, &tempargs)
		if err != nil {
			return args, err
		}
		args = append(args, tempargs...)
	}

	return args, nil
}
func DownloadJava(javaVer int) error {
	var adoptiumArch string
	var adoptiumOS string
	switch runtime.GOARCH {
	case "amd64":
		adoptiumArch = "x64"
	case "arm64":
		adoptiumArch = "aarch64"
	default:
		return fmt.Errorf("Unsupported Archicecture %s", runtime.GOARCH)
	}
	switch runtime.GOOS {
	case "linux":
		adoptiumOS = "linux"
	case "windows":
		adoptiumOS = "windows"
	case "darwin":
		adoptiumOS = "mac"
	default:
		return fmt.Errorf("Unsupported OS %s", runtime.GOOS)
	}
	javaAbsolute, err := filepath.Abs("java")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(javaAbsolute, 0755); err != nil {
		return err
	}

	javaManifestURL := fmt.Sprintf("https://api.adoptium.net/v3/assets/latest/%d/hotspot?image_type=jre&os=%s&architecture=%s", javaVer, adoptiumOS, adoptiumArch)
	var javamanifest []JavaManifest
	javamanifestresp, err := standart_http.Get(javaManifestURL)
	if err != nil {
		return err
	}
	javamanifestAbsolute, err := filepath.Abs(filepath.Join(javaAbsolute, "manifest.json"))
	javamanifestFile, err := os.Create(javamanifestAbsolute)
	if err != nil {
		return err
	}
	defer javamanifestFile.Close()
	reader := io.TeeReader(javamanifestresp.Body, javamanifestFile)
	err = json.NewDecoder(reader).Decode(&javamanifest)
	if err != nil {
		return err
	}

	if len(javamanifest) < 1 {
		return fmt.Errorf("версия java не найдена")
	}
	pack := javamanifest[0].Binary.Package
	javaArchivePath := filepath.Join(javaAbsolute, strconv.Itoa(javaVer), pack.Name)
	if err := UniversalDownloadFile(javaArchivePath, pack.URL, pack.SHA256, 256); err != nil {
		return err
	}

	return nil
}
func main() {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		fmt.Println("Unsupported Archicecture " + runtime.GOARCH)
		return
	}
	if runtime.GOOS != "linux" && runtime.GOOS != "windows" && runtime.GOOS != "mac" {
		fmt.Println("Unsupported OS " + runtime.GOOS)
		return
	}
	var manifest VersionsManifest
	if err := FetchJSON("https://piston-meta.mojang.com/mc/game/version_manifest_v2.json", &manifest, "versions/version_manifest_v2.json"); err != nil {
		fmt.Println(err)
		return
	}
	target := "26.3"
	if target == "latest" {
		target = manifest.Latest.Release
	}
	targetURL := ""
	targetSHA := ""
	for _, v := range manifest.Versions {
		if v.Ver == target {
			targetURL = v.URL
			targetSHA = v.SHA
			break
		}
	}
	if targetURL == "" {
		fmt.Print("Version not found")
		return
	}
	var targetmanifest TargetManifest //блять мне стоит быть более креативным по выбору назвний иначе я с ума сойду так
	targetmanifestPath := filepath.Join("versions", target, target+".json")
	err := DownloadFile(targetmanifestPath, targetURL, targetSHA)
	if err != nil {
		fmt.Println(err)
		return
	}
	file, err := os.Open(targetmanifestPath)
	if err != nil {
		fmt.Println(err)
		return
	}
	defer file.Close()
	targetmanifestBytes, err := io.ReadAll(file)
	if err != nil {
		fmt.Println(err)
		return
	}
	if err := json.Unmarshal(targetmanifestBytes, &targetmanifest); err != nil {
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
		abs, err := filepath.Abs(filepath.Join("libraries", lib.Downloads.Artifact.Path))
		if err != nil {
			fmt.Println(err)
			return
		}
		LibsList = append(LibsList, abs)
	}
	absoluteClientJarPath, err := filepath.Abs(filepath.Join("versions", target+".jar"))
	if err != nil {
		fmt.Println(err)
		return
	}
	LibsList = append(LibsList, absoluteClientJarPath)
	classpath := strings.Join(LibsList, string(os.PathListSeparator))
	gameDir := ".minecraft"
	absoluteGameDir, err := filepath.Abs(gameDir)
	if err != nil {
		fmt.Println(err)
		return
	}
	if err := os.MkdirAll(absoluteGameDir, 0755); err != nil {
		fmt.Println(err)
		return
	}
	assetDir := "assets"
	absoluteAssetDir, err := filepath.Abs(assetDir)
	if err != nil {
		fmt.Println(err)
		return
	}
	if err := os.MkdirAll(absoluteAssetDir, 0755); err != nil {
		fmt.Println(err)
		return
	}
	//Download assets part(why i am commenting ts)
	objectsPath := filepath.Join(absoluteAssetDir, "objects")
	if err := os.MkdirAll(objectsPath, 0755); err != nil {
		fmt.Println(err)
		return
	}
	indexDirPath := filepath.Join(absoluteAssetDir, "indexes")
	if err := os.MkdirAll(indexDirPath, 0755); err != nil {
		fmt.Println(err)
		return
	}
	indexFilePath := filepath.Join(indexDirPath, targetmanifest.AssetIndex.ID+".json")
	if err := DownloadFile(indexFilePath, targetmanifest.AssetIndex.URL, targetmanifest.AssetIndex.SHA); err != nil {
		fmt.Println(err)
		return
	}
	IndexFile, err := os.Open(indexFilePath)
	if err != nil {
		fmt.Println(err)
		return
	}
	defer IndexFile.Close()
	IndexFileReader, err := io.ReadAll(IndexFile)
	if err != nil {
		fmt.Println(err)
		return
	}
	var assetsmanifest IndexManifest
	if err := json.Unmarshal(IndexFileReader, &assetsmanifest); err != nil {
		fmt.Println(err)
		return
	}
	for _, v := range assetsmanifest.Objects {
		DownloadURL, err := url.JoinPath("https://resources.download.minecraft.net/", v.Hash[:2], v.Hash)
		if err != nil {
			fmt.Println(err)
			return
		}
		DownloadPath := filepath.Join(objectsPath, v.Hash[:2], v.Hash)
		wg.Add(1)
		Queue <- true
		go func(SHA string, URL string, Path string) {
			defer wg.Done()
			defer func() { <-Queue }()
			var onfault error
			for i := 1; i <= 3; i++ {
				err := DownloadFile(Path, URL, SHA)
				if err != nil {
					onfault = err
					fmt.Println(err)
				} else {
					onfault = nil
					break
				}
				if i != 3 {
					time.Sleep(time.Second * time.Duration(i) * time.Duration(i))
				}

			}
			if onfault != nil {
				fmt.Println(onfault)
				os.Exit(1)
			}

		}(v.Hash, DownloadURL, DownloadPath)

	}
	wg.Wait()
	if err := DownloadJava(targetmanifest.JavaVersion.Version); err != nil {
		fmt.Println(err)
		return
	}
	JVMflags, err := GetJavaFlags(targetmanifest)
	gameflags := []string{
		"-cp", classpath,

		// 2. Главный класс:
		targetmanifest.MainClass,

		// 3. Аргументы игры:
		"--username", "EskerSt",
		"--version", target,
		"--gameDir", absoluteGameDir,
		"--assetsDir", absoluteAssetDir,
		"--assetIndex", targetmanifest.AssetIndex.ID,
		"--uuid", "00000000-0000-0000-0000-000000000000",
		"--accessToken", "0",
		"--versionType", "release",
	}
	var args []string
	args = append(args, JVMflags...)
	args = append(args, gameflags...)
	cmd := exec.Command("java", args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Dir = absoluteGameDir
	if err := cmd.Run(); err != nil {
		fmt.Println("Ошибка запуска:", err)
	}
	fmt.Println("успех")
}
