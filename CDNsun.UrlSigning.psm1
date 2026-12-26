using namespace System.Runtime.CompilerServices
using namespace System.Text

class CDNsunUrlSigner {
    hidden [string] $Origin
    # Keep keys out of serialized instances without retaining signers after collection.
    hidden static [ConditionalWeakTable[object,string]] $Keys = [ConditionalWeakTable[object,string]]::new()

    CDNsunUrlSigner([object] $cdnDomain, [object] $urlSigningKey) {
        $this.Initialize($cdnDomain, $urlSigningKey, 'https')
    }

    CDNsunUrlSigner([object] $cdnDomain, [object] $urlSigningKey, [object] $scheme) {
        $this.Initialize($cdnDomain, $urlSigningKey, $scheme)
    }

    hidden [void] Initialize([object] $cdnDomain, [object] $urlSigningKey, [object] $scheme) {
        if ($cdnDomain -isnot [string] -or $cdnDomain -cnotmatch '\A[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)*\.?\z') {
            throw [ArgumentException]::new('Invalid CDN domain')
        }
        if ($urlSigningKey -isnot [string] -or !$urlSigningKey) {
            throw [ArgumentException]::new('Invalid URL Signing Key')
        }
        if ($scheme -isnot [string] -or $scheme -cnotmatch '\A(?:http|HTTP|https|HTTPS)\z') {
            throw [ArgumentException]::new('Invalid URL scheme')
        }
        [CDNsunUrlSigner]::CheckUnicode($urlSigningKey)
        $this.Origin = $scheme.ToLowerInvariant() + '://' + $cdnDomain
        [CDNsunUrlSigner]::Keys.Add($this, $urlSigningKey)
    }

    [string] SignUrl([object] $path) {
        return $this.SignUrl($path, @{})
    }

    [string] SignUrl([object] $path, [object] $options) {
        return $this.Origin + $this.Sign($path, $options, $false)
    }

    [string] SignPath([object] $path) {
        return $this.SignPath($path, @{})
    }

    [string] SignPath([object] $path, [object] $options) {
        return $this.Sign($path, $options, $false)
    }

    [string] SignHlsUrl([object] $path) {
        return $this.SignHlsUrl($path, @{})
    }

    [string] SignHlsUrl([object] $path, [object] $options) {
        return $this.Origin + $this.Sign($path, $options, $true)
    }

    [string] SignHlsPath([object] $path) {
        return $this.SignHlsPath($path, @{})
    }

    [string] SignHlsPath([object] $path, [object] $options) {
        return $this.Sign($path, $options, $true)
    }

    hidden static [void] CheckUnicode([string] $value) {
        try {
            $null = [UTF8Encoding]::new($false, $true).GetByteCount($value)
        } catch [EncoderFallbackException] {
            throw [ArgumentException]::new('Invalid Unicode text')
        }
    }

    hidden static [void] CheckQuery([string] $query) {
        foreach ($pair in $query.Split('&')) {
            $name = [uri]::UnescapeDataString($pair.Split('=', 2)[0])
            if ($name -cmatch '\A[a-zA-Z]+\z' -and $name.ToLowerInvariant() -cin 'secure', 'expires', 'ip') {
                throw [ArgumentException]::new('Reserved URL signing parameter')
            }
        }
    }

    hidden static [string] PreparePath([string] $file, [bool] $encodePath) {
        if ($file -cmatch '\A[a-zA-Z][a-zA-Z0-9+.-]*:') {
            throw [ArgumentException]::new('Expected a file path, not a URL')
        }
        if ($file.StartsWith([char] '/')) { $file = $file.Substring(1) }
        $segments = $file.Split('/')
        for ($i = 0; $i -lt $segments.Length; $i++) {
            $segment = $segments[$i]
            if (!$segment -or $segment -cmatch '\A\.{1,2}\z') {
                throw [ArgumentException]::new('Invalid file path segment')
            }
            if ($encodePath) {
                $segments[$i] = [uri]::EscapeDataString($segment)
            } elseif ($segment -cmatch '[^a-zA-Z0-9._~!$&''()*+,;=:@%-]|%(?![0-9a-fA-F]{2})|\A(?:\.|%2[eE]){1,2}\z') {
                throw [ArgumentException]::new('Invalid encoded file path')
            }
        }
        return '/' + ($segments -join '/')
    }

    hidden [string] Token([string] $expires, [string] $signedPath, [string] $ip) {
        $key = $null
        if (![CDNsunUrlSigner]::Keys.TryGetValue($this, [ref] $key)) {
            throw [InvalidOperationException]::new('Uninitialized URL signer')
        }
        $data = $expires + $signedPath + $key + $ip
        $digest = [Security.Cryptography.MD5]::HashData([Encoding]::UTF8.GetBytes($data))
        return [Buffers.Text.Base64Url]::EncodeToString($digest)
    }

    hidden [string] Sign([object] $path, [object] $options, [bool] $hls) {
        if ($path -isnot [string] -or !$path) {
            throw [ArgumentException]::new('Expected a file path')
        }
        [CDNsunUrlSigner]::CheckUnicode($path)
        if ($options -isnot [Collections.IDictionary]) {
            throw [ArgumentException]::new('Expected a hashtable of URL signing options')
        }
        $expires = ''
        $ip = ''
        $encodePath = $false
        $seen = @{}
        foreach ($entry in $options.GetEnumerator()) {
            $name = $entry.Key
            $value = $entry.Value
            if ($name -isnot [string] -or $name -cnotmatch '\A[a-zA-Z]+\z' -or $seen.ContainsKey($name)) {
                throw [ArgumentException]::new('Invalid URL signing option')
            }
            $seen[$name] = $true
            switch ($name.ToLowerInvariant()) {
                'expires' {
                    if ($null -eq $value -or $value.GetType() -notin [byte], [sbyte], [short], [ushort],
                        [int], [uint], [long], [ulong], [bigint] -or $value -le 0) {
                        throw [ArgumentException]::new('Expiration must be a positive UNIX timestamp')
                    }
                    $expires = $value.ToString([Globalization.CultureInfo]::InvariantCulture)
                }
                'ip' {
                    $address = $null
                    if ($value -isnot [string] -or ![ipaddress]::TryParse($value, [ref] $address) -or
                        $address.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or
                        !$address.ToString().Equals($value)) {
                        throw [ArgumentException]::new('Invalid IPv4 address')
                    }
                    $ip = $value
                }
                'encodepath' {
                    if ($value -isnot [bool]) { throw [ArgumentException]::new('encodePath must be a boolean') }
                    $encodePath = $value
                }
                default { throw [ArgumentException]::new('Unknown URL signing option') }
            }
        }

        $query = ''
        $fragment = ''
        if (!$encodePath) {
            $hash = $path.IndexOf([char] '#')
            if ($hash -ge 0) {
                $fragment = $path.Substring($hash)
                $path = $path.Substring(0, $hash)
            }
            $question = $path.IndexOf([char] '?')
            if ($question -ge 0) {
                $query = $path.Substring($question)
                $path = $path.Substring(0, $question)
                [CDNsunUrlSigner]::CheckQuery($query.Substring(1))
            }
        }
        $path = [CDNsunUrlSigner]::PreparePath($path, $encodePath)
        $signedPath = $path
        if ($hls) {
            $signedPath = $path.Substring(0, [Math]::Max(1, $path.LastIndexOf([char] '/')))
        }
        $auth = 'secure=' + $this.Token($expires, $signedPath, $ip)
        if ($expires) { $auth += '&expires=' + $expires }
        if ($ip) { $auth += '&ip=' + $ip }
        if ($hls) { return '/' + $auth + $path + $query + $fragment }
        if (!$query) { $query = '?' }
        elseif ($query.Length -gt 1 -and !$query.EndsWith([char] '&')) { $query += '&' }
        return $path + $query + $auth + $fragment
    }
}
