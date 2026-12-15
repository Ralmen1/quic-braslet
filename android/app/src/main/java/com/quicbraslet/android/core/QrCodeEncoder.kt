package com.quicbraslet.android.core

/**
 * Zero-dependency ISO/IEC 18004 QR Code encoder (Byte mode, ECC Level M, Versions 1..12).
 * Exact mirror of Python `src/qr_code.py` for offline `quicbraslet://v1?...` profile sharing
 * (up to 287 UTF-8 bytes) without adding megabytes of external QR libraries.
 */
object QrCodeEncoder {

    private data class VersionSpec(
        val version: Int,
        val ecPerBlock: Int,
        val g1Blocks: Int,
        val g1Data: Int,
        val g2Blocks: Int,
        val g2Data: Int,
        val alignCenters: IntArray,
    )

    private val VERSION_SPECS = arrayOf(
        VersionSpec(1, 10, 1, 16, 0, 0, intArrayOf()),
        VersionSpec(2, 16, 1, 28, 0, 0, intArrayOf(6, 18)),
        VersionSpec(3, 26, 1, 44, 0, 0, intArrayOf(6, 22)),
        VersionSpec(4, 18, 2, 32, 0, 0, intArrayOf(6, 26)),
        VersionSpec(5, 24, 2, 43, 0, 0, intArrayOf(6, 30)),
        VersionSpec(6, 16, 4, 27, 0, 0, intArrayOf(6, 34)),
        VersionSpec(7, 18, 4, 31, 0, 0, intArrayOf(6, 22, 38)),
        VersionSpec(8, 22, 2, 38, 2, 39, intArrayOf(6, 24, 42)),
        VersionSpec(9, 22, 3, 36, 2, 37, intArrayOf(6, 26, 46)),
        VersionSpec(10, 26, 4, 43, 1, 44, intArrayOf(6, 28, 50)),
        VersionSpec(11, 30, 1, 50, 4, 51, intArrayOf(6, 30, 54)),
        VersionSpec(12, 22, 6, 36, 2, 37, intArrayOf(6, 32, 58)),
    )

    private val GF_EXP = IntArray(512)
    private val GF_LOG = IntArray(256)

    init {
        var x = 1
        for (i in 0 until 255) {
            GF_EXP[i] = x
            GF_LOG[x] = i
            x = x shl 1
            if ((x and 0x100) != 0) x = x xor 0x11D
        }
        for (i in 255 until 512) {
            GF_EXP[i] = GF_EXP[i - 255]
        }
    }

    private fun gfMul(a: Int, b: Int): Int {
        if (a == 0 || b == 0) return 0
        return GF_EXP[GF_LOG[a] + GF_LOG[b]]
    }

    private fun rsGenerator(degree: Int): IntArray {
        var poly = intArrayOf(1)
        for (i in 0 until degree) {
            val root = GF_EXP[i]
            val nxt = IntArray(poly.size + 1)
            for (j in poly.indices) {
                nxt[j] = nxt[j] xor poly[j]
                nxt[j + 1] = nxt[j + 1] xor gfMul(poly[j], root)
            }
            poly = nxt
        }
        return poly
    }

    private fun rsRemainder(data: IntArray, ecCount: Int): IntArray {
        val gen = rsGenerator(ecCount)
        val rem = IntArray(ecCount)
        for (b in data) {
            val factor = b xor rem[0]
            for (k in 0 until ecCount - 1) rem[k] = rem[k + 1]
            rem[ecCount - 1] = 0
            if (factor != 0) {
                for (j in 0 until ecCount) {
                    rem[j] = rem[j] xor gfMul(gen[j + 1], factor)
                }
            }
        }
        return rem
    }

    private fun formatBitsEccM(mask: Int): Int {
        val data = mask and 0x7 // ECC Level M = 00
        var rem = data shl 10
        for (i in 14 downTo 10) {
            if (((rem ushr i) and 1) != 0) {
                rem = rem xor (0x537 shl (i - 10))
            }
        }
        return ((data shl 10) or rem) xor 0x5412
    }

    private fun versionBits(version: Int): Int {
        var rem = version shl 12
        for (i in 17 downTo 12) {
            if (((rem ushr i) and 1) != 0) {
                rem = rem xor (0x1F25 shl (i - 12))
            }
        }
        return (version shl 12) or rem
    }

    private fun maskCond(mask: Int, r: Int, c: Int): Boolean = when (mask) {
        0 -> (r + c) % 2 == 0
        1 -> r % 2 == 0
        2 -> c % 3 == 0
        3 -> (r + c) % 3 == 0
        4 -> ((r / 2) + (c / 3)) % 2 == 0
        5 -> ((r * c) % 2) + ((r * c) % 3) == 0
        6 -> (((r * c) % 2) + ((r * c) % 3)) % 2 == 0
        else -> (((r + c) % 2) + ((r * c) % 3)) % 2 == 0
    }

    private fun matchesFinderRun(mat: Array<BooleanArray>, r: Int, c: Int, dr: Int, dc: Int): Boolean {
        // 10111010000 or 00001011101
        val p1 = booleanArrayOf(true, false, true, true, true, false, true, false, false, false, false)
        val p2 = booleanArrayOf(false, false, false, false, true, false, true, true, true, false, true)
        var m1 = true
        var m2 = true
        for (k in 0 until 11) {
            val v = mat[r + dr * k][c + dc * k]
            if (v != p1[k]) m1 = false
            if (v != p2[k]) m2 = false
            if (!m1 && !m2) return false
        }
        return true
    }

    private fun penaltyScore(mat: Array<BooleanArray>): Int {
        val n = mat.size
        var score = 0
        for (r in 0 until n) {
            var run = 1
            for (c in 1 until n) {
                if (mat[r][c] == mat[r][c - 1]) run++ else {
                    if (run >= 5) score += 3 + (run - 5)
                    run = 1
                }
            }
            if (run >= 5) score += 3 + (run - 5)
        }
        for (c in 0 until n) {
            var run = 1
            for (r in 1 until n) {
                if (mat[r][c] == mat[r - 1][c]) run++ else {
                    if (run >= 5) score += 3 + (run - 5)
                    run = 1
                }
            }
            if (run >= 5) score += 3 + (run - 5)
        }
        for (r in 0 until n - 1) {
            for (c in 0 until n - 1) {
                val v = mat[r][c]
                if (v == mat[r][c + 1] && v == mat[r + 1][c] && v == mat[r + 1][c + 1]) {
                    score += 3
                }
            }
        }
        for (r in 0 until n) {
            for (c in 0..n - 11) {
                if (matchesFinderRun(mat, r, c, 0, 1)) score += 40
            }
        }
        for (c in 0 until n) {
            for (r in 0..n - 11) {
                if (matchesFinderRun(mat, r, c, 1, 0)) score += 40
            }
        }
        var dark = 0
        for (r in 0 until n) {
            for (c in 0 until n) if (mat[r][c]) dark++
        }
        val total = n * n
        val k = kotlin.math.abs(dark * 20 - total * 10) / total
        score += k * 10
        return score
    }

    /**
     * Encode UTF-8 text into a square QR boolean matrix (`true` = dark module, no quiet zone).
     * Throws IllegalArgumentException if UTF-8 payload exceeds 287 bytes.
     */
    fun encode(text: String): Array<BooleanArray> {
        val payload = text.toByteArray(Charsets.UTF_8)
        var spec: VersionSpec? = null
        for (s in VERSION_SPECS) {
            val totalData = s.g1Blocks * s.g1Data + s.g2Blocks * s.g2Data
            val countBits = if (s.version <= 9) 8 else 16
            if (4 + countBits + payload.size * 8 <= totalData * 8) {
                spec = s
                break
            }
        }
        requireNotNull(spec) { "QR payload too long (${payload.size} bytes; max 287 bytes)" }

        val totalDataBytes = spec.g1Blocks * spec.g1Data + spec.g2Blocks * spec.g2Data
        val countBits = if (spec.version <= 9) 8 else 16

        // 1) Bit stream (Byte mode 0100 + count + bytes + terminator + pad)
        val bits = ArrayList<Int>(totalDataBytes * 8)
        fun appendBits(v: Int, width: Int) {
            for (shift in width - 1 downTo 0) bits.add((v ushr shift) and 1)
        }
        appendBits(0b0100, 4)
        appendBits(payload.size, countBits)
        for (b in payload) appendBits(b.toInt() and 0xFF, 8)
        val capBits = totalDataBytes * 8
        val term = minOf(4, capBits - bits.size)
        appendBits(0, term)
        while (bits.size % 8 != 0) bits.add(0)

        val dataCw = IntArray(totalDataBytes)
        val filledBytes = bits.size / 8
        for (i in 0 until filledBytes) {
            var v = 0
            val base = i * 8
            for (k in 0 until 8) v = (v shl 1) or bits[base + k]
            dataCw[i] = v
        }
        val pad = intArrayOf(0xEC, 0x11)
        var pi = 0
        for (i in filledBytes until totalDataBytes) {
            dataCw[i] = pad[pi and 1]
            pi++
        }

        // 2) RS block split & interleave
        val blocksData = ArrayList<IntArray>(spec.g1Blocks + spec.g2Blocks)
        val blocksEc = ArrayList<IntArray>(spec.g1Blocks + spec.g2Blocks)
        var pos = 0
        repeat(spec.g1Blocks) {
            val blk = dataCw.copyOfRange(pos, pos + spec.g1Data)
            pos += spec.g1Data
            blocksData.add(blk)
            blocksEc.add(rsRemainder(blk, spec.ecPerBlock))
        }
        repeat(spec.g2Blocks) {
            val blk = dataCw.copyOfRange(pos, pos + spec.g2Data)
            pos += spec.g2Data
            blocksData.add(blk)
            blocksEc.add(rsRemainder(blk, spec.ecPerBlock))
        }

        val totalCw = totalDataBytes + (spec.g1Blocks + spec.g2Blocks) * spec.ecPerBlock
        val finalCw = IntArray(totalCw)
        var fPos = 0
        val maxD = blocksData.maxOf { it.size }
        for (i in 0 until maxD) {
            for (blk in blocksData) {
                if (i < blk.size) finalCw[fPos++] = blk[i]
            }
        }
        for (i in 0 until spec.ecPerBlock) {
            for (ec in blocksEc) {
                finalCw[fPos++] = ec[i]
            }
        }

        // 3) Function patterns
        val size = 17 + 4 * spec.version
        val baseMat = Array(size) { BooleanArray(size) }
        val isFunc = Array(size) { BooleanArray(size) }

        fun setFunc(r: Int, c: Int, dark: Boolean) {
            baseMat[r][c] = dark
            isFunc[r][c] = true
        }

        fun drawFinder(tr: Int, tc: Int) {
            for (dr in -1..7) {
                for (dc in -1..7) {
                    val r = tr + dr
                    val c = tc + dc
                    if (r in 0 until size && c in 0 until size) {
                        val inOuter = dr in 0..6 && dc in 0..6
                        val onBorder = dr == 0 || dr == 6 || dc == 0 || dc == 6
                        val inCenter = dr in 2..4 && dc in 2..4
                        setFunc(r, c, inOuter && (onBorder || inCenter))
                    }
                }
            }
        }

        drawFinder(0, 0)
        drawFinder(0, size - 7)
        drawFinder(size - 7, 0)

        for (i in 8 until size - 8) {
            setFunc(6, i, (i % 2) == 0)
            setFunc(i, 6, (i % 2) == 0)
        }

        val lastAlign = if (spec.alignCenters.isNotEmpty()) spec.alignCenters.last() else -1
        for (ar in spec.alignCenters) {
            for (ac in spec.alignCenters) {
                if ((ar == 6 && ac == 6) || (ar == 6 && ac == lastAlign) || (ar == lastAlign && ac == 6)) continue
                for (dr in -2..2) {
                    for (dc in -2..2) {
                        val dark = maxOf(kotlin.math.abs(dr), kotlin.math.abs(dc)) != 1
                        setFunc(ar + dr, ac + dc, dark)
                    }
                }
            }
        }

        setFunc(size - 8, 8, true)
        for (i in 0 until 9) {
            if (i != 6) {
                isFunc[8][i] = true
                isFunc[i][8] = true
            }
        }
        for (i in 0 until 8) {
            isFunc[8][size - 1 - i] = true
            isFunc[size - 1 - i][8] = true
        }

        if (spec.version >= 7) {
            val vbits = versionBits(spec.version)
            for (i in 0 until 18) {
                val bit = ((vbits ushr i) and 1) != 0
                val r = i / 3
                val c = size - 11 + (i % 3)
                setFunc(r, c, bit)
                setFunc(c, r, bit)
            }
        }

        // 4) Zigzag data placement
        var bitIdx = 0
        val totalBits = finalCw.size * 8
        var col = size - 1
        var upward = true
        while (col > 0) {
            if (col == 6) col--
            val rows = if (upward) (size - 1 downTo 0) else (0 until size)
            for (r in rows) {
                for (dc in 0 downTo -1) {
                    val c = col + dc
                    if (!isFunc[r][c]) {
                        val dark = if (bitIdx < totalBits) {
                            ((finalCw[bitIdx ushr 3] ushr (7 - (bitIdx and 7))) and 1) != 0
                        } else {
                            false
                        }
                        baseMat[r][c] = dark
                        bitIdx++
                    }
                }
            }
            col -= 2
            upward = !upward
        }

        // 5) Best mask selection
        var bestMat: Array<BooleanArray>? = null
        var bestPen = Int.MAX_VALUE
        for (mask in 0 until 8) {
            val cand = Array(size) { r -> baseMat[r].copyOf() }
            for (r in 0 until size) {
                for (c in 0 until size) {
                    if (!isFunc[r][c] && maskCond(mask, r, c)) {
                        cand[r][c] = !cand[r][c]
                    }
                }
            }
            val fbits = formatBitsEccM(mask)
            for (i in 0 until 15) {
                val bit = ((fbits ushr i) and 1) != 0
                when {
                    i < 6 -> cand[i][8] = bit
                    i < 8 -> cand[i + 1][8] = bit
                    i == 8 -> cand[8][7] = bit
                    else -> cand[8][14 - i] = bit
                }
                if (i < 8) {
                    cand[8][size - 1 - i] = bit
                } else {
                    cand[size - 15 + i][8] = bit
                }
            }
            val pen = penaltyScore(cand)
            if (pen < bestPen) {
                bestPen = pen
                bestMat = cand
            }
        }
        return bestMat!!
    }
}
