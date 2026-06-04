/**
 * Implementasi Algoritma Kriptografi Elgamal (Asimetris)
 * Ditulis dalam Vanilla JavaScript (ES6+ dengan BigInt)
 * Tanpa menggunakan library eksternal / Web Crypto API.
 */

// ============================================================================
// FUNGSI MATEMATIKA KRIPTOGRAFI
// ============================================================================

function modPow(base, exponent, modulus) {
    if (modulus === 1n) return 0n;
    let result = 1n;
    base = base % modulus;
    while (exponent > 0n) {
        if (exponent % 2n === 1n) {
            result = (result * base) % modulus;
        }
        exponent = exponent / 2n;
        base = (base * base) % modulus;
    }
    return result;
}

function modInverse(a, m) {
    let [m0, y, x] = [m, 0n, 1n];
    if (m === 1n) return 0n;
    while (a > 1n) {
        let q = a / m;
        let t = m;
        m = a % m;
        a = t;
        t = y;
        y = x - q * y;
        x = t;
    }
    if (x < 0n) {
        x += m0;
    }
    return x;
}

function getRandomBigInt(min, max) {
    let range = (max - min) + 1n;
    let str = "";
    let rangeStr = range.toString();
    for (let i = 0; i < rangeStr.length; i++) {
        str += Math.floor(Math.random() * 10).toString();
    }
    let res = BigInt(str);
    res = (res % range) + min;
    return res;
}

// ============================================================================
// LOGIKA ANTARMUKA PENGGUNA (UI)
// ============================================================================

document.addEventListener('DOMContentLoaded', () => {
    
    // 1. Elemen DOM: Pembangkitan Kunci
    const pInput = document.getElementById('p-input');
    const gInput = document.getElementById('g-input');
    const pubOut = document.getElementById('public-key-out');
    const privOut = document.getElementById('private-key-out');
    const pError = document.getElementById('p-error');
    
    // 2. Elemen DOM: Enkripsi
    const plainIn = document.getElementById('plain-text-in');
    const encP = document.getElementById('enc-p');
    const encG = document.getElementById('enc-g');
    const encY = document.getElementById('enc-y');
    const encK = document.getElementById('enc-k');
    const cipherOut = document.getElementById('cipher-text-out');
    const encLog = document.getElementById('enc-log');
    const plainError = document.getElementById('plain-error');
    
    // 3. Elemen DOM: Dekripsi
    const cipherIn = document.getElementById('cipher-text-in');
    const decX = document.getElementById('dec-x');
    const decP = document.getElementById('dec-p');
    const plainOut = document.getElementById('plain-text-out');
    const decLog = document.getElementById('dec-log');

    // ------------------------------------------------------------------------
    // REAL-TIME VALIDATION (Visual Feedback)
    // ------------------------------------------------------------------------
    pInput.addEventListener('input', () => {
        const pStr = pInput.value.trim();
        // Hanya validasi karakter non-angka saat mengetik
        if(!pStr) {
             pInput.classList.remove('input-error');
             pError.style.display = 'none';
             return;
        }
        if(!/^\d+$/.test(pStr)) {
            pInput.classList.add('input-error');
            pError.style.display = 'block';
            pError.innerText = "Nilai harus berupa angka numerik.";
        } else {
            pInput.classList.remove('input-error');
            pError.style.display = 'none';
        }
    });

    plainIn.addEventListener('input', () => {
        if (!encP.value) return;
        try {
            const p = BigInt(encP.value);
            const text = plainIn.value;
            let invalid = false;
            
            for (let i = 0; i < text.length; i++) {
                if (BigInt(text.charCodeAt(i)) >= p) {
                    invalid = true;
                    break;
                }
            }
            
            if (invalid) {
                plainIn.classList.add('input-error');
                plainError.style.display = 'block';
            } else {
                plainIn.classList.remove('input-error');
                plainError.style.display = 'none';
            }
        } catch(e) {}
    });

    // ------------------------------------------------------------------------
    // CORE LOGIC
    // ------------------------------------------------------------------------

    // Fitur "Acak Parameter (p & g)"
    document.getElementById('btn-generate-params').addEventListener('click', () => {
        const safeParams = [
            { p: 2357n, g: 2n },
            { p: 3571n, g: 2n },
            { p: 7919n, g: 7n },
            { p: 104729n, g: 6n }
        ];
        
        const selected = safeParams[Math.floor(Math.random() * safeParams.length)];
        
        pInput.value = selected.p.toString();
        gInput.value = selected.g.toString();
        
        pInput.dispatchEvent(new Event('input')); // Hilangkan gaya error
        
        // Bersihkan Log
        encLog.value = "";
        decLog.value = "";
    });

    // Pembangkitan Kunci (Key Generation)
    document.getElementById('btn-generate-keys').addEventListener('click', () => {
        try {
            if (!pInput.value || !gInput.value) {
                alert("Masukkan nilai p dan g terlebih dahulu!");
                return;
            }
            
            const p = BigInt(pInput.value);
            const g = BigInt(gInput.value);
            
            if (p <= 2n) {
                alert("Nilai p harus berupa bilangan prima yang lebih besar dari 2!");
                return;
            }
            
            const x = getRandomBigInt(2n, p - 2n);
            const y = modPow(g, x, p);
            
            pubOut.value = `p: ${p.toString()}\ng: ${g.toString()}\ny: ${y.toString()}`;
            privOut.value = `x: ${x.toString()}`;
            
            // DISTRIBUSI OTOMATIS
            encP.value = p.toString();
            encG.value = g.toString();
            encY.value = y.toString();
            
            decP.value = p.toString();
            decX.value = x.toString();
            
            // Bersihkan Log 
            encLog.value = "";
            decLog.value = "";
            
            // Cek ulang teks plaintext
            plainIn.dispatchEvent(new Event('input'));
            
        } catch (e) {
            alert("Error Pembangkitan Kunci: Pastikan input hanya berupa angka.");
            console.error(e);
        }
    });

    // Proses Enkripsi (Encryption)
    document.getElementById('btn-encrypt').addEventListener('click', () => {
        try {
            const text = plainIn.value;
            if (!text) return alert("Pesan tidak boleh kosong!");
            if (!encP.value || !encG.value || !encY.value) return alert("Kunci Publik (p, g, y) belum lengkap!");
            
            const p = BigInt(encP.value);
            const g = BigInt(encG.value);
            const y = BigInt(encY.value);
            
            const k = getRandomBigInt(2n, p - 2n);
            encK.value = k.toString(); 
            
            let cipherPairs = [];
            let logText = "===== MEMULAI PROSES ENKRIPSI =====\n\n";
            
            for (let i = 0; i < text.length; i++) {
                const char = text[i];
                const m = BigInt(text.charCodeAt(i));
                
                if (m >= p) {
                    const errorMsg = `Error: Nilai ASCII karakter '${char}' adalah ${m}, melebihi atau sama dengan bilangan prima p (${p}). Sesuai syarat Elgamal (m < p), harap naikkan nilai prima p Anda!`;
                    encLog.value = logText + `\n[PROSES ENKRIPSI DIBATALKAN]\n${errorMsg}`;
                    plainIn.classList.add('input-error');
                    plainError.style.display = 'block';
                    alert("Nilai ASCII karakter melebihi bilangan prima p!");
                    return;
                }
                
                const a = modPow(g, k, p);
                const yk = modPow(y, k, p);
                const b = (yk * m) % p;
                
                cipherPairs.push(`${a},${b}`);
                
                logText += `Karakter '${char}' -> ASCII: ${m}\n`;
                logText += `-> Menghitung a = g^k mod p\n   = ${g}^${k} mod ${p}\n   = ${a}\n`;
                logText += `-> Menghitung b = (y^k * m) mod p\n   = (${y}^${k} * ${m}) mod ${p}\n   = ${b}\n`;
                logText += `------------------------------------------------------\n`;
            }
            
            logText += "\n===== ENKRIPSI SELESAI =====";
            cipherOut.value = cipherPairs.join(" ");
            encLog.value = logText;
            
            cipherIn.value = cipherOut.value;
            
        } catch (e) {
            alert("Terjadi kesalahan saat proses enkripsi.");
            console.error(e);
        }
    });

    // Proses Dekripsi (Decryption)
    document.getElementById('btn-decrypt').addEventListener('click', () => {
        try {
            const text = cipherIn.value.trim();
            if (!text) return alert("Ciphertext tidak boleh kosong!");
            if (!decP.value || !decX.value) return alert("Kunci Privat (x) dan Prima (p) belum lengkap!");
            
            const p = BigInt(decP.value);
            const x = BigInt(decX.value);
            
            // Regex split untuk menangani spasi ganda (/\s+/)
            const pairs = text.split(/\s+/);
            let plainTextResult = "";
            let logText = "===== MEMULAI PROSES DEKRIPSI =====\n\n";
            
            for (let i = 0; i < pairs.length; i++) {
                // Proteksi blok kosong
                if (!pairs[i]) continue;
                
                const parts = pairs[i].split(",");
                if (parts.length !== 2) continue;
                
                const a = BigInt(parts[0]);
                const b = BigInt(parts[1]);
                
                const ax = modPow(a, x, p);
                const axInverse = modInverse(ax, p);
                const m = (b * axInverse) % p;
                const char = String.fromCharCode(Number(m));
                
                plainTextResult += char;
                
                logText += `Membaca (a,b): (${a}, ${b})\n`;
                logText += `-> Menghitung a^x mod p\n   = ${a}^${x} mod ${p}\n   = ${ax}\n`;
                logText += `-> Invers Modular dari ${ax} mod ${p} = ${axInverse}\n`;
                logText += `-> Plaintext m = (b * invers) mod p\n   = (${b} * ${axInverse}) mod ${p}\n   = ${m}\n`;
                logText += `-> Karakter: '${char}'\n`;
                logText += `------------------------------------------------------\n`;
            }
            
            logText += "\n===== DEKRIPSI SELESAI =====";
            plainOut.value = plainTextResult;
            decLog.value = logText;
            
        } catch (e) {
            alert("Terjadi kesalahan dekripsi. Pastikan format Ciphertext adalah: a1,b1 a2,b2");
            console.error(e);
        }
    });

    // ------------------------------------------------------------------------
    // FITUR: Tombol Salin Cepat (Copy to Clipboard)
    // ------------------------------------------------------------------------
    const copyButtons = document.querySelectorAll('.btn-copy');
    copyButtons.forEach(btn => {
        btn.addEventListener('click', (e) => {
            const targetId = e.target.getAttribute('data-target');
            const targetEl = document.getElementById(targetId);
            if (targetEl && targetEl.value) {
                navigator.clipboard.writeText(targetEl.value).then(() => {
                    const originalText = e.target.innerText;
                    e.target.innerText = "Tersalin!";
                    e.target.style.color = "var(--accent-hover)";
                    setTimeout(() => {
                        e.target.innerText = originalText;
                        e.target.style.color = "";
                    }, 2000);
                }).catch(err => {
                    console.error('Gagal menyalin teks: ', err);
                    alert("Gagal menyalin. Silakan coba blok teks secara manual.");
                });
            }
        });
    });
});
