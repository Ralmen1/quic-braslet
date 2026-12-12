package com.quicbraslet.android.core

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

class BrasletCoreTest {

    @Test
    fun testDomainRoutingAndServiceToggles() {
        val defaultCfg = BrasletConfig(mode = BrasletConfig.MODE_ONLINE)
        assertTrue(defaultCfg.hasOnlineServer())
        assertTrue(defaultCfg.isUsingPublicHelper())
        val active = defaultCfg.activeTcpBridgeDomains()
        assertTrue(DomainRouter.isBrasletDomain("www.youtube.com"))
        assertTrue(DomainRouter.isBrasletDomain("rr2---sn-abc.googlevideo.com"))
        assertTrue(DomainRouter.isBrasletDomain("cdn.discordapp.com"))
        assertFalse(DomainRouter.isTcpBridgeDomain("cdn.discordapp.com", active))
        assertTrue(DomainRouter.isTcpBridgeDomain("updates.discord.com", active))
        assertTrue(DomainRouter.isTcpBridgeDomain("chatgpt.com", active))
        assertTrue(DomainRouter.isTcpBridgeDomain("claude.ai", active))
        assertTrue(DomainRouter.isTcpBridgeDomain("www.instagram.com", active))
        assertTrue(DomainRouter.isTcpBridgeDomain("t.me", active))
        assertTrue(DomainRouter.isTcpBridgeDomain("web.telegram.org", active))
        assertFalse(DomainRouter.isManagedDomain("ya.ru", active))
        assertFalse(DomainRouter.isManagedDomain("www.google.com", active))

        assertTrue(DomainRouter.isTelegramDcIp("149.154.167.51"))
        assertTrue(DomainRouter.isTelegramDcIp("149.154.175.53"))
        assertTrue(DomainRouter.isTelegramDcIp("91.108.56.130"))
        assertTrue(DomainRouter.isTelegramDcIp("91.108.8.10"))
        assertTrue(DomainRouter.isTelegramDcIp("95.161.76.100"))
        assertFalse(DomainRouter.isTelegramDcIp("149.154.164.13")) // telegra.ph HTTPS-only host
        assertFalse(DomainRouter.isTelegramDcIp("149.154.167.99")) // t.me / telegram.org HTTPS web host
        assertFalse(DomainRouter.isLocalTcpBypass("www.twitch.tv"))
        assertFalse(DomainRouter.isLocalTcpBypass("eun12.playlist.ttvnw.net"))
        assertFalse(DomainRouter.isLocalTcpBypass("static-cdn.jtvnw.net"))
        assertFalse(DomainRouter.isTelegramDcIp("149.154.159.1"))
        assertFalse(DomainRouter.isTelegramDcIp("1.1.1.1"))
        assertFalse(DomainRouter.isTelegramDcIp("not-an-ip"))
        assertTrue(DomainRouter.domainMatches("deepl.com", defaultCfg.activePublicAiDomains()))
        assertTrue(DomainRouter.domainMatches("rutor.info", defaultCfg.activePublicAiDomains()))
        assertTrue(DomainRouter.domainMatches("telegra.ph", defaultCfg.activePublicAiDomains()))

        assertTrue(DomainRouter.isTelegramDcIpv6("2001:67c:4e8:f002:0:0:0:a"))
        assertTrue(DomainRouter.isTelegramDcIpv6("2001:067c:04e8:f004::a"))
        assertTrue(DomainRouter.isTelegramDcIpv6("2001:b28:f23d:f001::a"))
        assertTrue(DomainRouter.isTelegramDcIpv6("2a0a:f280:0:0:0:0:0:1"))
        assertFalse(DomainRouter.isTelegramDcIpv6("2606:4700:4700::1111"))
        assertFalse(DomainRouter.isTelegramDcIpv6("2a00:1450:4001:810::200e"))

        assertTrue(DomainRouter.isNoOobTlsSplit("www.instagram.com"))
        assertTrue(DomainRouter.isNoOobTlsSplit("static.cdninstagram.com"))
        assertTrue(DomainRouter.isNoOobTlsSplit("scontent.fbcdn.net"))
        assertFalse(DomainRouter.isNoOobTlsSplit("x.com"))
        assertFalse(DomainRouter.isNoOobTlsSplit("www.youtube.com"))

        val noGpt = defaultCfg.copy(enableChatGpt = false, enableTelegram = false, extraDomains = listOf("gemini.google.com"))
        val act2 = noGpt.activeTcpBridgeDomains()
        assertFalse(DomainRouter.isTcpBridgeDomain("chatgpt.com", act2))
        assertFalse(DomainRouter.isTcpBridgeDomain("t.me", act2))
        assertTrue(DomainRouter.isTcpBridgeDomain("claude.ai", act2))
        assertTrue(DomainRouter.isTcpBridgeDomain("gemini.google.com", act2))
        assertEquals("helper.example.com" to 8443, DomainRouter.parseEndpoint("helper.example.com:8443"))
        assertEquals("helper.example.com" to 8443, DomainRouter.parseEndpoint("helper.example.com"))
        assertNull(DomainRouter.parseEndpoint("bad:99999"))
    }

    @Test
    fun testTlsClientHelloSniAndMidSplit() {
        val host = "x.com"
        val rec = buildMinimalTlsClientHelloRecord(host)
        val res = TlsSniParser.parseTlsRecord(rec)
        assertNotNull(res)
        assertEquals(host, res!!.sni)
        assertTrue(res.sniMidOffset > 5 && res.sniMidOffset < rec.size)
        val split = TlsSniParser.splitTlsRecordAt(rec, res.sniMidOffset)
        assertNotNull(split)
        val (r1, r2) = split!!
        assertEquals(0x16.toByte(), r1[0])
        assertEquals(0x16.toByte(), r2[0])
        val len1 = ((r1[3].toInt() and 0xFF) shl 8) or (r1[4].toInt() and 0xFF)
        val len2 = ((r2[3].toInt() and 0xFF) shl 8) or (r2[4].toInt() and 0xFF)
        assertEquals(r1.size - 5, len1)
        assertEquals(r2.size - 5, len2)
        // Neither record alone contains the full hostname, yet reassembled payload equals original ClientHello body
        assertFalse(String(r1, Charsets.ISO_8859_1).contains(host))
        assertFalse(String(r2, Charsets.ISO_8859_1).contains(host))
        val reassembledBody = r1.copyOfRange(5, r1.size) + r2.copyOfRange(5, r2.size)
        assertArrayEquals(rec.copyOfRange(5, rec.size), reassembledBody)

        // Verify smart multi-cut splits BOTH leading subdomain keyword AND SLD on long YouTube/Instagram CDNs!
        val cases = listOf(
            "youtubei.googleapis.com" to listOf("youtubei", "youtube", "googleapis"),
            "rr3---sn-hxb54vo-304s.googlevideo.com" to listOf("googlevideo"),
            "instagram.fled1-1.fna.fbcdn.net" to listOf("instagram", "fbcdn"),
            "scontent-arn2-1.cdninstagram.com" to listOf("cdninstagram", "instagram"),
        )
        for ((h, forbiddenWords) in cases) {
            val chRec = buildMinimalTlsClientHelloRecord(h)
            val parsed = TlsSniParser.parseTlsRecord(chRec)
            assertNotNull(parsed)
            assertEquals(h, parsed!!.sni)
            assertEquals(2, parsed.splitOffsets.size)
            val recs = TlsSniParser.splitTlsRecordMulti(chRec, parsed.splitOffsets)
            assertNotNull(recs)
            assertEquals(3, recs!!.size)
            val joined = ByteArrayOutputStream()
            for (r in recs) {
                assertEquals(0x16.toByte(), r[0])
                val rLen = ((r[3].toInt() and 0xFF) shl 8) or (r[4].toInt() and 0xFF)
                assertEquals(r.size - 5, rLen)
                val asStr = String(r, 5, rLen, Charsets.ISO_8859_1)
                for (bad in forbiddenWords) {
                    assertFalse("Record for $h leaked unbroken '$bad': $asStr", asStr.contains(bad))
                }
                joined.write(r, 5, rLen)
            }
            assertArrayEquals(chRec.copyOfRange(5, chRec.size), joined.toByteArray())
        }
    }

    @Test
    fun testDnsParserAndEmptyNoError() {
        val q = byteArrayOf(
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x06, 'c'.code.toByte(), 'l'.code.toByte(), 'a'.code.toByte(), 'u'.code.toByte(), 'd'.code.toByte(), 'e'.code.toByte(),
            0x02, 'a'.code.toByte(), 'i'.code.toByte(), 0x00,
            0x00, 0x1C, 0x00, 0x01 // AAAA, IN
        )
        val parsed = DnsParser.parseQuestion(q)
        assertNotNull(parsed)
        assertEquals("claude.ai", parsed!!.qname)
        assertEquals(28, parsed.qtype)
        val empty = DnsParser.buildEmptyNoError(q, parsed.qEnd, hasEdns = false)
        assertEquals(0x12.toByte(), empty[0])
        assertEquals(0x34.toByte(), empty[1])
        assertEquals(0, empty[7].toInt()) // ANCOUNT = 0
    }

    @Test
    fun testStatelessResetAndDiscordVoice() {
        val scid = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8)
        val validShort = byteArrayOf(0x41) + scid + ByteArray(20)
        val foreignShort = byteArrayOf(0x41) + byteArrayOf(9, 9, 9, 9, 9, 9, 9, 9) + ByteArray(20)
        assertFalse(QuicInitialParser.isStatelessReset(validShort, scid))
        assertTrue(QuicInitialParser.isStatelessReset(foreignShort, scid))

        assertTrue(DiscordVoiceHelper.isVoicePort(50012))
        assertTrue(DiscordVoiceHelper.isDiscoveryOrStun(byteArrayOf(0x00, 0x01, 0x00, 0x46) + ByteArray(70)))
        assertTrue(DiscordVoiceHelper.isDiscoveryOrStun(byteArrayOf(0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4.toByte(), 0x42) + ByteArray(12)))
        assertFalse(DiscordVoiceHelper.isDiscoveryOrStun(byteArrayOf(0x80.toByte(), 0x78) + ByteArray(80)))
        val decoy = DiscordVoiceHelper.buildDecoyPacket()
        assertEquals(1200, decoy.size)
        assertEquals(0xC5.toByte(), decoy[0])
    }

    @Test
    fun testQuicStreamReassemblerSpanMerge() {
        val ch = buildMinimalTlsClientHelloBody("www.youtube.com")
        val r = QuicInitialParser.StreamReassembler()
        // Add out-of-order overlapping chunks simulating post-quantum Chrome CRYPTO frames
        r.add(30, ch.copyOfRange(30, ch.size))
        r.add(0, ch.copyOfRange(0, 40))
        assertEquals("www.youtube.com", r.extractSni())
    }

    @Test
    fun testUpdateManagerVersionAndReleaseJson() {
        assertTrue(UpdateManager.compareVersions("v1.2.1", "1.2.0") > 0)
        assertTrue(UpdateManager.compareVersions("1.10.0", "1.2.9") > 0)
        assertEquals(0, UpdateManager.compareVersions("v1.2.0", "1.2.0"))
        assertTrue(UpdateManager.compareVersions("1.1.9", "1.2.0") < 0)

        val ghJson = """
            {
              "tag_name": "v1.3.0",
              "html_url": "https://github.com/Ralmen1/quic-braslet/releases/tag/v1.3.0",
              "author": { "login": "Ralmen1", "name": "NestedName" },
              "body": "Line 1\nLine 2",
              "assets": [
                {
                  "name": "QuicBraslet-windows-x64.zip",
                  "size": 40000000,
                  "uploader": { "login": "github-actions[bot]" },
                  "browser_download_url": "https://github.com/Ralmen1/quic-braslet/releases/download/v1.3.0/QuicBraslet-windows-x64.zip"
                },
                {
                  "name": "QuicBraslet-android.apk",
                  "size": 11200000,
                  "uploader": { "login": "github-actions[bot]" },
                  "browser_download_url": "https://github.com/Ralmen1/quic-braslet/releases/download/v1.3.0/QuicBraslet-android.apk"
                }
              ]
            }
        """.trimIndent()

        val upd = UpdateManager.parseReleaseJson(ghJson, "1.2.0")
        assertNotNull(upd)
        assertEquals("1.3.0", upd!!.version)
        assertEquals(11200000L, upd.apkSize)
        assertTrue(upd.apkUrl.endsWith("QuicBraslet-android.apk"))
        assertTrue(upd.notes.contains("Line 1\nLine 2"))
        assertNull(UpdateManager.parseReleaseJson(ghJson, "1.3.0"))
    }

    @Test
    fun testDebugModeLogging() {
        val defaultCfg = BrasletConfig()
        assertFalse(defaultCfg.debugMode)
        RuntimeStats.clearLogs()
        RuntimeStats.debugMode = false
        RuntimeStats.debug("hidden-line")
        assertFalse(RuntimeStats.getLogsText().contains("hidden-line"))
        RuntimeStats.debugMode = true
        RuntimeStats.debug("visible-dev-line")
        assertTrue(RuntimeStats.getLogsText().contains("visible-dev-line"))
        RuntimeStats.debugMode = false
        RuntimeStats.clearLogs()
    }

    @Test
    fun testTelegramWsBridgeObf2AndDcInference() {
        assertEquals(1, TelegramWsBridge.inferDcFromIp("149.154.175.54"))
        assertEquals(2, TelegramWsBridge.inferDcFromIp("149.154.167.41"))
        assertEquals(3, TelegramWsBridge.inferDcFromIp("149.154.175.211"))
        assertEquals(4, TelegramWsBridge.inferDcFromIp("149.154.167.91"))
        assertEquals(5, TelegramWsBridge.inferDcFromIp("91.108.56.130"))
        assertEquals(1, TelegramWsBridge.inferDcFromIp("2001:b28:f23d:f001::7"))
        assertEquals(2, TelegramWsBridge.inferDcFromIp("2001:67c:4e8:f002::a"))
        assertEquals(4, TelegramWsBridge.inferDcFromIp("2001:67c:4e8:f004::9"))
        assertEquals(5, TelegramWsBridge.inferDcFromIp("2001:b28:f23f:f005::a"))

        assertTrue(TelegramWsBridge.decodeCfDomain("virkgj.com").endsWith(".co.uk"))

        // Build a synthetic direct Obfuscated2 64B init (Intermediate 0xEEEEEEEE, dc_idx=0)
        val rnd = ByteArray(64) { i -> (i * 7 + 11).toByte() }
        rnd[0] = 0x42
        val key = rnd.copyOfRange(8, 40)
        val iv = rnd.copyOfRange(40, 56)
        val enc = javax.crypto.Cipher.getInstance("AES/CTR/NoPadding")
        enc.init(javax.crypto.Cipher.ENCRYPT_MODE, javax.crypto.spec.SecretKeySpec(key, "AES"), javax.crypto.spec.IvParameterSpec(iv))
        val ks = enc.update(rnd)
        val tailPlain = byteArrayOf(0xEE.toByte(), 0xEE.toByte(), 0xEE.toByte(), 0xEE.toByte(), 0x00, 0x00, 0x12, 0x34)
        val initPkt = rnd.copyOf()
        for (i in 0 until 8) {
            initPkt[56 + i] = ((tailPlain[i].toInt() and 0xFF) xor (ks[56 + i].toInt() and 0xFF) xor (rnd[56 + i].toInt() and 0xFF)).toByte()
        }
        val parsed = TelegramWsBridge.parseDirectObf2Init(initPkt, "149.154.167.41")
        assertNotNull(parsed)
        assertEquals(2, parsed!!.dcId)
        assertEquals(0xEEEEEEEE.toInt(), parsed.protoTag)

        // TLS ClientHello must NOT be parsed as Obfuscated2
        val tlsRec = buildMinimalTlsClientHelloRecord("t.me")
        assertNull(TelegramWsBridge.parseDirectObf2Init(tlsRec, "149.154.167.99"))
    }

    @Test
    fun testV142SecurityAndParserRegressions() {
        // #10 Uppercase SNI preserves valid split offset
        val upperRec = buildMinimalTlsClientHelloRecord("Example.COM")
        val upperParsed = TlsSniParser.parseTlsRecord(upperRec)
        assertNotNull(upperParsed)
        assertEquals("example.com", upperParsed!!.sni)
        assertTrue(upperParsed.sniMidOffset > 5 && upperParsed.sniMidOffset < upperRec.size)

        // #32 StreamReassembler shorter retransmit does not overwrite longer chunk
        val ch = buildMinimalTlsClientHelloBody("www.youtube.com")
        val reasm = QuicInitialParser.StreamReassembler()
        reasm.add(0, ch)
        reasm.add(0, ch.copyOfRange(0, 10))
        assertEquals("www.youtube.com", reasm.extractSni())

        // #29 Service toggles remove books/forums and telegra.ph from public helper domains
        val offCfg = BrasletConfig(mode = BrasletConfig.MODE_ONLINE, enableBooksForums = false, enableTelegram = false)
        val pubDoms = offCfg.activePublicAiDomains()
        assertFalse(DomainRouter.domainMatches("rutracker.org", pubDoms))
        assertFalse(DomainRouter.domainMatches("flibusta.is", pubDoms))
        assertFalse(DomainRouter.domainMatches("telegra.ph", pubDoms))

        // #38 IPv6 endpoint parsing & whitespace token validation
        assertEquals("2001:db8::1" to 8443, DomainRouter.parseEndpoint("[2001:db8::1]:8443"))
        assertEquals("2001:db8::1" to 8443, DomainRouter.parseEndpoint("2001:db8::1"))
        assertNull(DomainRouter.parseEndpoint("bad host:8443"))
        assertFalse(BrasletConfig(euEndpoint = "1.2.3.4:8443", token = "bad token 123").hasOnlineServer())

        // #28 SHA256SUMS.txt parsing & release JSON checksum URL extraction
        val digest = "a".repeat(64)
        val sums = "$digest  QuicBraslet-android.apk\n"
        assertEquals(digest, UpdateManager.parseSha256Sums(sums, "QuicBraslet-android.apk"))
        assertNull(UpdateManager.parseSha256Sums(sums, "other.apk"))
    }

    @Test
    fun testHelperRelayClientEofCleanShutdown() {
        // #02 Verify remote EOF exits readLoop cleanly (isClosed == true) without 100% CPU spin
        val srv = java.net.ServerSocket(0, 4, java.net.InetAddress.getByName("127.0.0.1"))
        val port = srv.localPort
        val srvThread = Thread {
            try {
                srv.accept().use { cli ->
                    val reader = cli.getInputStream().bufferedReader()
                    reader.readLine()
                    cli.getOutputStream().write("OK\n".toByteArray(Charsets.US_ASCII))
                    cli.getOutputStream().flush()
                    // Immediately close connection -> remote EOF!
                }
            } catch (_: Exception) {}
        }
        srvThread.isDaemon = true
        srvThread.start()

        try {
            val rc = HelperRelayClient("EOF", "127.0.0.1", port, "test_token_12345", useTls = false)
            val deadline = System.currentTimeMillis() + 1500L
            while (!rc.isClosed && System.currentTimeMillis() < deadline) {
                Thread.sleep(20)
            }
            assertTrue("HelperRelayClient must close cleanly on remote EOF", rc.isClosed)
            assertNull(rc.resolveHost("example.com", 300L))
            rc.close()
        } finally {
            try { srv.close() } catch (_: Exception) {}
        }
    }

    private fun buildMinimalTlsClientHelloBody(host: String): ByteArray {
        val hb = host.toByteArray(Charsets.US_ASCII)
        val sniExt = ByteArrayOutputStream().apply {
            write(0x00); write(0x00) // ext type SNI
            val listLen = hb.size + 3
            val extLen = listLen + 2
            write((extLen ushr 8) and 0xFF); write(extLen and 0xFF)
            write((listLen ushr 8) and 0xFF); write(listLen and 0xFF)
            write(0x00) // host_name
            write((hb.size ushr 8) and 0xFF); write(hb.size and 0xFF)
            write(hb)
        }.toByteArray()

        val body = ByteArrayOutputStream().apply {
            write(0x03); write(0x03) // legacy version
            write(ByteArray(32)) // random
            write(0x00) // session id len
            write(0x00); write(0x02); write(0x13); write(0x01) // cipher suite
            write(0x01); write(0x00) // compression
            write((sniExt.size ushr 8) and 0xFF); write(sniExt.size and 0xFF)
            write(sniExt)
        }.toByteArray()

        return ByteArrayOutputStream().apply {
            write(0x01) // ClientHello
            write((body.size ushr 16) and 0xFF)
            write((body.size ushr 8) and 0xFF)
            write(body.size and 0xFF)
            write(body)
        }.toByteArray()
    }

    private fun buildMinimalTlsClientHelloRecord(host: String): ByteArray {
        val ch = buildMinimalTlsClientHelloBody(host)
        return byteArrayOf(0x16, 0x03, 0x01, ((ch.size ushr 8) and 0xFF).toByte(), (ch.size and 0xFF).toByte()) + ch
    }
}
