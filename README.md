# CDNsun URL Signing for PowerShell

A PowerShell library for signing CDNsun URLs and paths.

## Requirements

PowerShell 7.6 or later.

## Installation

Clone this repository next to your application directory. Place the `using module` statement shown below at the top of your script.

## Configuration

Pass your CDN domain without a scheme or path and your URL Signing Key to `[CDNsunUrlSigner]::new`. The examples read the key from `CDNSUN_URL_SIGNING_KEY`. The scheme defaults to `https`. Pass `'http'` as the third argument to use HTTP.

## Usage

Call `SignUrl` or `SignHlsUrl` for a full URL, or `SignPath` or `SignHlsPath` for a path. Pass a file path and an optional hashtable with `expires` (a positive UNIX timestamp in seconds), `ip` (an IPv4 address) or `encodePath` (set to `$true` for a raw UTF-8 path instead of an already encoded path).

### Sign a URL

```powershell
using module ../url-signing-function-powershell/CDNsun.UrlSigning.psd1

$signer = [CDNsunUrlSigner]::new('cdn.mycompany.com', $env:CDNSUN_URL_SIGNING_KEY)
$signer.SignUrl('/images/photo.jpg')
```

### Sign a URL with expiration

```powershell
$signer.SignUrl('/images/photo.jpg', @{ expires = 2524647600 })
```

### Sign an HLS URL

```powershell
$signer.SignHlsUrl('/streams/live/playlist.m3u8')
```

### Sign an HLS URL with expiration

```powershell
$signer.SignHlsUrl('/streams/live/playlist.m3u8', @{ expires = 2524647600 })
```

## Error handling

The signer throws an `ArgumentException` if the configuration, path or options are invalid.

## Documentation

[CDNsun URL Signing](https://cdnsun.com/knowledgebase/cdn-static/setting-a-url-signing-protect-your-cdn-content)
