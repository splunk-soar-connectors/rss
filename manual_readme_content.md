## Modules

This app uses the sgmllib3k module which is licensed under the BSD 2-Clause license

## URL extraction limitations

- Use absolute HTTP(S) destinations in HTML links and images. The app validates these destinations as whole URLs and skips relative destinations. Anchor labels are scanned for non-URL indicators only.
- Separate adjacent URLs in prose with whitespace. URLs that touch can be missed or read as one token, and prose discovery can miss URLs embedded in structured text. Use angle brackets or quotes around a URL when punctuation could be part of its query or fragment.
- Internationalized hostnames require the `idna` library supplied by the SOAR runtime, and validation can vary with the installed version. Ordinary ASCII hostnames and IP literals can still be extracted when that library is unavailable.
