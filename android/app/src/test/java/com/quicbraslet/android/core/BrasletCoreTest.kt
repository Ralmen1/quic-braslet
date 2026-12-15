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
    fun testReleaseRoutingContract() {
        val cfg = BrasletConfig(mode = BrasletConfig.MODE_ONLINE)
        val pubDomains = cfg.activePublicAiDomains()
        // YouTube player API must stay local first (only in fallback list) to avoid EU GGC assignment
        assertFalse(DomainRouter.domainMatches("youtubei.googleapis.com", pubDomains))
        assertFalse(DomainRouter.domainMatches("www.youtube.com", pubDomains))
        assertTrue(DomainRouter.domainMatches("youtubei.googleapis.com", cfg.activePublicFallbackDomains()))
        assertTrue(DomainRouter.domainMatches("chatgpt.com", pubDomains))
        assertTrue(DomainRouter.domainMatches("rutracker.org", pubDomains))
        // Built-in EU profile services remain strictly read-only
        assertEquals(cfg, cfg.withUpdatedActiveProfileServices(
            true, false, false, false, false, false, false, listOf("extra.example")
        ))
        // Game CDNs and local LAN suffixes bypass both local TCP split and online routing
        assertTrue(DomainRouter.domainMatches("cdn.steamcontent.com.", DomainRouter.GAME_CDN_SKIP))
        assertFalse(DomainRouter.domainMatches("notsteamcontent.com", DomainRouter.GAME_CDN_SKIP))
        assertFalse(DomainRouter.isLocalTcpBypass("cdn.steamcontent.com"))
        assertFalse(DomainRouter.isLocalTcpBypass("printer.lan"))
        // Redaction scrubs custom secrets & AUTH tokens while keeping diagnostic target IPs readable
        val clean = BrasletConfig.redactSecrets("AUTH mysecret123 target 83.174.196.208", listOf("mysecret123"))
        assertFalse(clean.contains("mysecret123"))
        assertTrue(clean.contains("83.174.196.208"))
    }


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
        assertTrue(DomainRouter.isRuExcluded("yastatic.net"))
        assertTrue(DomainRouter.isRuExcluded("cdn.yastatic.net"))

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
        assertFalse(DomainRouter.domainMatches("youtubei.googleapis.com", defaultCfg.activePublicAiDomains()))
        assertTrue(DomainRouter.domainMatches("youtubei.googleapis.com", defaultCfg.activePublicFallbackDomains()))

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

        // Mandatory SHA-256: downloadApk must fail closed when sha256Url is blank (no unverified APK install)
        val tmpDir = kotlin.io.path.createTempDirectory("qb_upd_test").toFile()
        try {
            var threw = false
            try {
                UpdateManager.downloadApk(
                    UpdateInfo(
                        version = "9.9.9",
                        tagName = "v9.9.9",
                        apkUrl = "http://127.0.0.1:1/never.apk",
                        apkSize = 100L,
                        notes = "",
                        htmlUrl = "https://example.com",
                        sha256Url = "",
                    ),
                    tmpDir,
                ) { _, _ -> }
            } catch (_: IllegalStateException) {
                threw = true
            }
            assertTrue("downloadApk must fail closed without SHA256SUMS.txt", threw)
        } finally {
            tmpDir.deleteRecursively()
        }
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

        // Clean Cloudflare Anycast fallback pool & Google IPv4 detector
        assertTrue(TelegramWsBridge.CF_ANYCAST_FALLBACK_IPS.size >= 5)
        assertTrue(TelegramWsBridge.CF_ANYCAST_FALLBACK_IPS.contains("104.18.2.2"))
        assertTrue(DomainRouter.isGoogleIpv4("172.217.116.4"))
        assertTrue(DomainRouter.isGoogleIpv4("142.251.156.4"))
        assertFalse(DomainRouter.isGoogleIpv4("178.176.159.141"))
        assertFalse(DomainRouter.isGoogleIpv4("104.18.2.2"))

        // TlsClientHelloSplitSocket must buffer Conscrypt's fragmented 5-byte TLS record header + body
        // and split across the SNI into multiple valid TLS Plaintext records
        val captured = ByteArrayOutputStream()
        val fakeSock = object : java.net.Socket() {
            override fun getOutputStream(): java.io.OutputStream = captured
            override fun sendUrgentData(data: Int) {}
        }
        val splitSock = TelegramWsBridge.TlsClientHelloSplitSocket(fakeSock, useOob = false, sleepMs = 0L)
        val cfHello = buildMinimalTlsClientHelloRecord("kws2.pclead.co.uk")
        val splitOut = splitSock.getOutputStream()
        // Simulate Android Conscrypt writing 5-byte TLS header separately, flushing, then writing body
        splitOut.write(cfHello, 0, 5)
        splitOut.flush()
        assertEquals("Header-only write must be buffered until full ClientHello arrives", 0, captured.size())
        splitOut.write(cfHello, 5, cfHello.size - 5)
        splitOut.flush()
        val wire = captured.toByteArray()
        assertTrue("Split TLS records must add >=10 bytes of extra record headers", wire.size >= cfHello.size + 10)
        // Parse every TLS record on the wire and verify reassembled ClientHello matches original & breaks SNI
        val reassembled = ByteArrayOutputStream()
        var pos = 0
        var recCount = 0
        while (pos + 5 <= wire.size) {
            assertEquals(0x16.toByte(), wire[pos])
            val rLen = ((wire[pos + 3].toInt() and 0xFF) shl 8) or (wire[pos + 4].toInt() and 0xFF)
            assertTrue(pos + 5 + rLen <= wire.size)
            val pieceStr = String(wire, pos + 5, rLen, Charsets.ISO_8859_1)
            assertFalse("Split record leaked unbroken pclead SNI", pieceStr.contains("pclead"))
            reassembled.write(wire, pos + 5, rLen)
            pos += 5 + rLen
            recCount++
        }
        assertEquals(wire.size, pos)
        assertTrue("Expected >= 3 split TLS records for kws2.pclead.co.uk", recCount >= 3)
        assertArrayEquals(cfHello.copyOfRange(5, cfHello.size), reassembled.toByteArray())

        // Subsequent writes pass straight through untouched
        val beforeTail = captured.size()
        splitOut.write("TAIL".toByteArray(Charsets.US_ASCII))
        splitOut.flush()
        assertEquals(beforeTail + 4, captured.size())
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

        // #29 Built-in EU allowlist is fixed read-only; custom profiles manage their own services/domains & routeAllApps
        val pubCfg = BrasletConfig(mode = BrasletConfig.MODE_ONLINE)
        val pubDoms = pubCfg.activePublicAiDomains()
        assertTrue(DomainRouter.domainMatches("rutracker.org", pubDoms))
        assertFalse(DomainRouter.domainMatches("youtubei.googleapis.com", pubDoms))
        assertTrue(DomainRouter.domainMatches("youtubei.googleapis.com", pubCfg.activePublicFallbackDomains()))
        assertTrue(DomainRouter.domainMatches("telegra.ph", pubDoms))
        val unchangedPub = pubCfg.withUpdatedActiveProfileServices(
            routeAllApps = true,
            enableChatGpt = false,
            enableClaude = false,
            enableInstagram = false,
            enableTelegram = false,
            enableDiscordTcp = false,
            enableBooksForums = false,
            extraDomains = listOf("blocked.example.org"),
        )
        assertFalse(unchangedPub.routeAllApps)
        assertTrue(unchangedPub.enableChatGpt)
        assertTrue(unchangedPub.extraDomains.isEmpty())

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

    @Test
    fun testHelperRelayClientAutoReconnect() {
        val srv = java.net.ServerSocket(0, 4, java.net.InetAddress.getByName("127.0.0.1"))
        val port = srv.localPort
        val srvThread = Thread {
            try {
                // Connection #1: accept auth then immediately drop (EOF)
                srv.accept().use { c1 ->
                    c1.getInputStream().bufferedReader().readLine()
                    c1.getOutputStream().write("OK\n".toByteArray(Charsets.US_ASCII))
                    c1.getOutputStream().flush()
                }
                // Connection #2: accept reconnect and answer DNS
                srv.accept().use { c2 ->
                    val r = c2.getInputStream().bufferedReader()
                    r.readLine()
                    c2.getOutputStream().write("OK\n".toByteArray(Charsets.US_ASCII))
                    c2.getOutputStream().flush()
                    while (true) {
                        val line = r.readLine() ?: break
                        val parts = line.trim().split(" ")
                        if (parts.size == 3 && parts[0] == "D") {
                            c2.getOutputStream().write("DNS ${parts[1]} 1.1.1.1\n".toByteArray(Charsets.US_ASCII))
                            c2.getOutputStream().flush()
                        } else if (parts.isNotEmpty() && parts[0] == "Q") {
                            break
                        }
                    }
                }
            } catch (_: Exception) {}
        }
        srvThread.isDaemon = true
        srvThread.start()

        try {
            val rc = HelperRelayClient("RECONN", "127.0.0.1", port, "test_token_12345", useTls = false)
            // Wait for EOF disconnect then automatic reconnect
            val deadline = System.currentTimeMillis() + 3000L
            var resolved: String? = null
            while (System.currentTimeMillis() < deadline) {
                resolved = rc.resolveHost("example.com", 300L)
                if (resolved == "1.1.1.1") break
                Thread.sleep(100)
            }
            assertEquals("1.1.1.1", resolved)
            rc.close()
        } finally {
            try { srv.close() } catch (_: Exception) {}
        }
    }

    @Test
    fun testRingPhaseContinuityAndSpeedChange() {
        var now = 100.0
        val ctrl = RingPhaseController(initialPeriodSec = 50.0, clockSec = { now }, initialAngle = 15.0)
        assertEquals(15.0, ctrl.tick(), 1e-6)

        repeat(10) {
            now += 1.0
            ctrl.tick()
        }
        assertEquals(87.0, ctrl.angle, 1e-6)

        // Speed change commits elapsed time under OLD period (50s -> +36 deg -> 123 deg) without jump
        repeat(4) {
            now += 1.0
            ctrl.tick()
        }
        now += 1.0
        assertEquals(123.0, ctrl.setPeriod(20.0), 1e-6)

        // Next 2s advance under NEW 20s period (+36 deg -> 159 deg)
        now += 2.0
        assertEquals(159.0, ctrl.tick(), 1e-6)

        // Pause & resume across 40s background idle produces zero phase jump
        now += 1.0
        val pausedAngle = ctrl.pause()
        assertEquals(177.0, pausedAngle, 1e-6)
        now += 40.0
        assertEquals(pausedAngle, ctrl.tick(), 1e-6)
        assertEquals(pausedAngle, ctrl.resume(), 1e-6)
        now += 0.5
        assertEquals(186.0, ctrl.tick(), 1e-6)

        // OS sleep jump (>5s single frame) must not teleport dot
        now += 120.0
        assertEquals(186.0, ctrl.tick(), 1e-6)
    }

    @Test
    fun testTrafficSamplerAndCounterReset() {
        val ts = TrafficSampler(windowSeconds = 30)
        val s0 = ts.record(0L, 0L, null, nowSec = 10.0)
        assertEquals(0.0, s0.rxMbps!!, 1e-6)
        assertEquals("—", UiFormatters.formatLatencyMs(s0.latencyMs))

        val s1 = ts.record(2L * 1_048_576L, 1_048_576L, 45L, nowSec = 11.0)
        assertEquals(2.0, s1.rxMbps!!, 1e-6)
        assertEquals(1.0, s1.txMbps!!, 1e-6)
        assertEquals(3L * 1_048_576L, s1.windowBytes)
        assertEquals("2,0 МБ/с", UiFormatters.formatSpeedMbps(s1.rxMbps))
        assertEquals("3,00 МБ", UiFormatters.formatBytesRu(s1.windowBytes))
        assertEquals("45 мс", UiFormatters.formatLatencyMs(s1.latencyMs))

        // Counter reset -> re-baselines to 0.0 without negative/spike values
        val s2 = ts.record(1024L, 512L, 50L, nowSec = 12.0)
        assertEquals(0.0, s2.rxMbps!!, 1e-6)
        assertEquals(0.0, s2.txMbps!!, 1e-6)

        // Unavailable counters -> honest null -> "—"
        val s3 = ts.record(null, null, null, nowSec = 13.0)
        assertNull(s3.rxMbps)
        assertEquals("—", UiFormatters.formatSpeedMbps(s3.rxMbps))
    }

    @Test
    fun testConfigV2MigrationValidationAndRedaction() {
        // Legacy custom server migration -> "Мой сервер"
        val (profs, activeId) = BrasletConfig.migrateLegacyToV2(
            legacyEu = "custom.example.net:9443",
            legacyMsk = "",
            legacyToken = "dummy_android_secret_77",
            legacyUseTls = true,
        )
        assertEquals(2, profs.size)
        assertEquals(BrasletConfig.BUILTIN_EU_PROFILE_ID, profs[0].id)
        assertTrue(profs[0].builtin)
        assertEquals("Мой сервер", profs[1].name)
        assertEquals(profs[1].id, activeId)

        // Serialize + parse round-trip & corrupt JSON returns null (never silently clobbers)
        val json = BrasletConfig.serializeProfiles(profs) { "enc:$it" }
        val parsed = BrasletConfig.parseProfiles(json) { it.removePrefix("enc:") }
        assertNotNull(parsed)
        assertEquals(2, parsed!!.size)
        assertEquals("dummy_android_secret_77", parsed[1].token)
        assertNull(BrasletConfig.parseProfiles("{broken_json") { it })

        // Validation rules
        val errs = BrasletConfig.validateProfileDraft(
            name = "",
            euRaw = "bad:99999",
            mskRaw = "bad:99999",
            tokenInput = "short",
            existingProfiles = profs,
        )
        assertTrue(errs.containsKey("name"))
        assertTrue(errs.containsKey("euEndpoint"))
        assertTrue(errs.containsKey("token"))

        val sameErrs = BrasletConfig.validateProfileDraft(
            name = "Node 2",
            euRaw = "1.2.3.4:8443",
            mskRaw = "1.2.3.4:8443",
            tokenInput = "valid_secret_1234",
            existingProfiles = profs,
        )
        assertTrue(sameErrs.containsKey("mskEndpoint"))

        val keepErrs = BrasletConfig.validateProfileDraft(
            name = "Мой сервер",
            euRaw = "[2001:db8::1]:8443",
            mskRaw = "",
            tokenInput = "",
            existingProfiles = profs,
            editingId = profs[1].id,
            existingToken = profs[1].token,
        )
        assertTrue(keepErrs.isEmpty())

        // Domain normalization
        val (validDoms, invalidDoms) = BrasletConfig.normalizeCustomDomains("HTTPS://Sub.Example.COM/a, *.foo.org., bad_dom, sub.example.com")
        assertEquals(listOf("sub.example.com", "foo.org"), validDoms)
        assertEquals(listOf("bad_dom"), invalidDoms)

        // Secret redaction & RuntimeStats filtering
        RuntimeStats.clearLogs()
        RuntimeStats.setSecretRedactionValues(listOf("dummy_android_secret_77"))
        RuntimeStats.log("[ИНФО] AUTH dummy_android_secret_77")
        RuntimeStats.log("[ГОТОВО] Подключено")
        RuntimeStats.log("[ОШИБКА] Отказ: dummy_android_secret_77")
        val txt = RuntimeStats.getLogsText()
        assertFalse(txt.contains("dummy_android_secret_77"))
        assertTrue(txt.contains("[СКРЫТО]"))
        assertEquals(1, RuntimeStats.getFilteredEntries("error", "").size)
        assertEquals(1, RuntimeStats.getFilteredEntries("all", "подключено").size)
        RuntimeStats.clearLogs()

        // Error classification
        assertEquals("tls", UiFormatters.classifyHelperError("TLS_PIN_MISMATCH").first)
        assertEquals("auth", UiFormatters.classifyHelperError("UNAUTHORIZED").first)
        assertEquals("timeout", UiFormatters.classifyHelperError("SocketTimeoutException: timed out").first)
        assertEquals("unreachable", UiFormatters.classifyHelperError("ConnectException").first)
    }

    @Test
    fun testPerProfileServicesAndSerializationRoundTrip() {
        var cfg = BrasletConfig(mode = BrasletConfig.MODE_ONLINE)
        assertTrue(cfg.servicesSummaryText().contains("фиксированный список"))

        val p1 = ServerProfile(id = "srv_one", name = "Мой EU", euEndpoint = "one.example.net:9443", token = "secret_token_one")
        val p2 = ServerProfile(id = "srv_two", name = "Мой US", euEndpoint = "two.example.net:9443", token = "secret_token_two")
        assertTrue(p1.routeAllApps)
        cfg = cfg.withUpsertedProfile(p1).withUpsertedProfile(p2).withSelectedProfile("srv_one")
        assertTrue(cfg.routeAllApps)
        assertTrue(cfg.servicesSummaryText().contains("Все сайты и приложения"))

        cfg = cfg.withUpdatedActiveProfileServices(
            routeAllApps = false,
            enableChatGpt = true,
            enableClaude = false,
            enableInstagram = true,
            enableTelegram = true,
            enableDiscordTcp = true,
            enableBooksForums = false,
            extraDomains = listOf("custom.example.org"),
        )
        assertFalse(cfg.routeAllApps)
        assertFalse(cfg.enableClaude)
        assertEquals(listOf("custom.example.org"), cfg.extraDomains)

        // Second profile stays independent with routeAllApps = true
        val onTwo = cfg.withSelectedProfile("srv_two")
        assertTrue(onTwo.routeAllApps)
        assertTrue(onTwo.enableClaude)
        assertTrue(onTwo.extraDomains.isEmpty())

        // Round-trip JSON serialization preserves per-profile service fields
        val json = BrasletConfig.serializeProfiles(cfg.profiles)
        val parsed = BrasletConfig.parseProfiles(json)
        assertNotNull(parsed)
        val restoredOne = parsed!!.first { it.id == "srv_one" }
        val restoredTwo = parsed.first { it.id == "srv_two" }
        assertFalse(restoredOne.routeAllApps)
        assertFalse(restoredOne.enableClaude)
        assertEquals(listOf("custom.example.org"), restoredOne.extraDomains)
        assertTrue(restoredTwo.routeAllApps)
        assertTrue(restoredTwo.enableClaude)
        assertTrue(restoredTwo.enableSupercell)
        assertTrue(DomainRouter.domainMatches("msftconnecttest.com", DomainRouter.LOCAL_INFRA_SKIP))

        // Supercell group parity & builtin EU isolation
        val builtinOnly = BrasletConfig().activeProfile()
        assertFalse(builtinOnly.enableSupercell)
        assertFalse(BrasletConfig().activePublicAiDomains().contains("brawlstarsgame.com"))
        assertTrue(onTwo.activeTcpBridgeDomains().contains("brawlstarsgame.com"))
        assertFalse(BrasletConfig.SERVICE_DISCORD_TCP.contains("discord.media"))
    }

    @Test
    fun testMegaFonGgcStrategyCacheAndClusterKey() {
        // 1) redirector.googlevideo.com must NOT share "*.googlevideo.com" cache key with GGC media nodes
        assertEquals(
            "redirector.googlevideo.com",
            com.quicbraslet.android.vpn.LocalSocks5Router.strategyKey("redirector.googlevideo.com")
        )
        assertEquals(
            "*.googlevideo.com",
            com.quicbraslet.android.vpn.LocalSocks5Router.strategyKey("rr1---sn-hxb54vo-304d.googlevideo.com")
        )
        assertEquals(
            "*.googlevideo.com",
            com.quicbraslet.android.vpn.LocalSocks5Router.strategyKey("r2---sn-2o25g5-5v.googlevideo.com")
        )

        // 2) Sibling Russian ISP GGC nodes share cluster key while unrelated clusters stay isolated
        assertEquals(
            "ggc:sn-hxb54vo",
            com.quicbraslet.android.vpn.LocalSocks5Router.ggcClusterKey("rr1---sn-hxb54vo-304d.googlevideo.com")
        )
        assertEquals(
            "ggc:sn-hxb54vo",
            com.quicbraslet.android.vpn.LocalSocks5Router.ggcClusterKey("rr4---sn-hxb54vo-304s.googlevideo.com")
        )
        assertEquals(
            "ggc:sn-25glene6",
            com.quicbraslet.android.vpn.LocalSocks5Router.ggcClusterKey("rr4---sn-25glene6.googlevideo.com")
        )
        assertNull(com.quicbraslet.android.vpn.LocalSocks5Router.ggcClusterKey("redirector.googlevideo.com"))
        assertNull(com.quicbraslet.android.vpn.LocalSocks5Router.ggcClusterKey("www.youtube.com"))

        // 3) Per-domain cached DISOOB_MID MUST stay first even when unrelated domains won with TLSREC_OOB,
        //    while global lastFallbackWinner still avoids pushing TTL=1 disorder onto unrelated domains!
        val ggcOrder = com.quicbraslet.android.vpn.LocalSocks5Router.buildStrategyCandidates(
            noOob = false,
            cachedStrategy = com.quicbraslet.android.vpn.LocalSocks5Router.BypassStrategy.DISOOB_MID,
            globalWinner = com.quicbraslet.android.vpn.LocalSocks5Router.BypassStrategy.TLSREC_NO_OOB,
            tlsRecOobWinCount = 5,
        )
        assertEquals(com.quicbraslet.android.vpn.LocalSocks5Router.BypassStrategy.DISOOB_MID, ggcOrder.first())

        val otherDomainOrder = com.quicbraslet.android.vpn.LocalSocks5Router.buildStrategyCandidates(
            noOob = false,
            cachedStrategy = null,
            globalWinner = com.quicbraslet.android.vpn.LocalSocks5Router.BypassStrategy.DISOOB_MID,
            tlsRecOobWinCount = 5,
        )
        assertEquals(com.quicbraslet.android.vpn.LocalSocks5Router.BypassStrategy.TLSREC_OOB, otherDomainOrder.first())

        // 4) Cold-start YouTube GGC media tries TLSREC_OOB -> DISOOB_MID directly (1.25s mobile discovery)
        val coldGgcOrder = com.quicbraslet.android.vpn.LocalSocks5Router.buildStrategyCandidates(
            noOob = false,
            cachedStrategy = null,
            globalWinner = com.quicbraslet.android.vpn.LocalSocks5Router.BypassStrategy.TCPSPLIT_HDR2,
            tlsRecOobWinCount = 5,
            isGgcMedia = true,
        )
        assertEquals(com.quicbraslet.android.vpn.LocalSocks5Router.BypassStrategy.TLSREC_OOB, coldGgcOrder[0])
        assertEquals(com.quicbraslet.android.vpn.LocalSocks5Router.BypassStrategy.DISOOB_MID, coldGgcOrder[1])
        assertFalse(DomainRouter.isPostHeaderVideo("redirector.googlevideo.com"))
        assertTrue(DomainRouter.isPostHeaderVideo("rr1---sn-hxb54vo-304d.googlevideo.com"))
        assertTrue(DomainRouter.isPostHeaderVideo("rr1---sn-hxb54vo-304d.xn--ngstr-lra8j.com"))
        assertEquals("*.googlevideo.com", com.quicbraslet.android.vpn.LocalSocks5Router.strategyKey("rr1---sn-hxb54vo-304d.xn--ngstr-lra8j.com"))
        assertEquals("ggc:sn-hxb54vo", com.quicbraslet.android.vpn.LocalSocks5Router.ggcClusterKey("rr1---sn-hxb54vo-304d.xn--ngstr-lra8j.com"))

        // Meta Reels/CDN domains must drop QUIC immediately (TSPU blocks direct Meta UDP), share *.instagram.com strategy cache,
        // and try DISORDER_MID right after TLSREC_NO_OOB!
        assertTrue(DomainRouter.isForceRelayOnly("scontent-arn2-1.cdninstagram.com"))
        assertTrue(DomainRouter.isForceRelayOnly("instagram.fhel5-1.fna.fbcdn.net"))
        assertTrue(DomainRouter.isForceRelayOnly("connect.facebook.net"))
        assertTrue(DomainRouter.isNoOobTlsSplit("connect.facebook.net"))
        assertTrue(DomainRouter.isInstagramEdgeHost("www.instagram.com"))
        assertTrue(DomainRouter.isInstagramEdgeHost("i.instagram.com"))
        assertFalse(DomainRouter.isInstagramEdgeHost("scontent-arn2-1.cdninstagram.com"))
        assertTrue(DomainRouter.isMetaIpv4("157.240.205.174"))
        assertTrue(DomainRouter.isMetaIpv4("31.13.72.53"))
        assertTrue(DomainRouter.isMetaIpv4("57.144.244.128"))
        assertFalse(DomainRouter.isMetaIpv4("142.251.157.4"))
        val qBytes = DnsParser.buildAQuery("i.instagram.com")
        assertNotNull(qBytes)
        val parsedQ = DnsParser.parseQuestion(qBytes!!)
        assertNotNull(parsedQ)
        assertEquals("i.instagram.com", parsedQ!!.qname)
        assertEquals(1, parsedQ.qtype)
        // Build synthetic DNS response (CNAME -> A 157.240.205.63) and verify parseAAnswers
        val resp = ByteArrayOutputStream().apply {
            write(byteArrayOf(0x42, 0x51, 0x81.toByte(), 0x80.toByte(), 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00))
            write(qBytes.copyOfRange(12, qBytes.size))
            // Answer 1: CNAME pointer 0xC00C -> "x.c"
            write(byteArrayOf(0xC0.toByte(), 0x0C, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x05, 0x01, 'x'.code.toByte(), 0x01, 'c'.code.toByte(), 0x00))
            // Answer 2: A pointer 0xC00C -> 157.240.205.63
            write(byteArrayOf(0xC0.toByte(), 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 157.toByte(), 240.toByte(), 205.toByte(), 63.toByte()))
        }.toByteArray()
        assertEquals(listOf("157.240.205.63"), DnsParser.parseAAnswers(resp))
        assertEquals("*.instagram.com", com.quicbraslet.android.vpn.LocalSocks5Router.strategyKey("i.instagram.com"))
        assertEquals("*.instagram.com", com.quicbraslet.android.vpn.LocalSocks5Router.strategyKey("graph.instagram.com"))
        val metaOrder = com.quicbraslet.android.vpn.LocalSocks5Router.buildStrategyCandidates(
            noOob = true,
            cachedStrategy = null,
            globalWinner = null,
            tlsRecOobWinCount = 5,
            isGgcMedia = false,
        )
        assertEquals(com.quicbraslet.android.vpn.LocalSocks5Router.BypassStrategy.TLSREC_NO_OOB, metaOrder[0])
        assertEquals(com.quicbraslet.android.vpn.LocalSocks5Router.BypassStrategy.DISORDER_MID, metaOrder[1])
    }

    @Test
    fun testQuickSettingsTileVisualAndToggle() {
        val online = com.quicbraslet.android.widget.BrasletTileFormatter.resolve(
            state = RuntimeStats.STATE_ONLINE,
            configuredMode = BrasletConfig.MODE_ONLINE,
            activeProfileName = "Встроенный EU",
        )
        assertTrue(online.active)
        assertFalse(online.busy)
        assertEquals("QUIC-Браслет", online.label)
        assertEquals("Встроенный EU", online.subtitle)
        assertTrue(com.quicbraslet.android.widget.BrasletTileFormatter.shouldStopOnClick(RuntimeStats.STATE_ONLINE))

        val onlineFallback = com.quicbraslet.android.widget.BrasletTileFormatter.resolve(
            state = RuntimeStats.STATE_ONLINE,
            configuredMode = BrasletConfig.MODE_ONLINE,
            activeProfileName = "  ",
        )
        assertEquals("Онлайн", onlineFallback.subtitle)

        val local = com.quicbraslet.android.widget.BrasletTileFormatter.resolve(
            state = RuntimeStats.STATE_LOCAL,
            configuredMode = BrasletConfig.MODE_LOCAL,
            activeProfileName = "Локально",
        )
        assertTrue(local.active)
        assertEquals("Локальный", local.subtitle)
        assertTrue(com.quicbraslet.android.widget.BrasletTileFormatter.shouldStopOnClick(RuntimeStats.STATE_LOCAL))

        val connecting = com.quicbraslet.android.widget.BrasletTileFormatter.resolve(
            state = RuntimeStats.STATE_CONNECTING,
            configuredMode = BrasletConfig.MODE_ONLINE,
            activeProfileName = "Встроенный EU",
        )
        assertTrue(connecting.active)
        assertTrue(connecting.busy)
        assertEquals("Подключение...", connecting.subtitle)
        assertTrue(com.quicbraslet.android.widget.BrasletTileFormatter.shouldStopOnClick(RuntimeStats.STATE_CONNECTING))

        val offOnline = com.quicbraslet.android.widget.BrasletTileFormatter.resolve(
            state = RuntimeStats.STATE_OFF,
            configuredMode = BrasletConfig.MODE_ONLINE,
            activeProfileName = "",
        )
        assertFalse(offOnline.active)
        assertEquals("Выкл · Онлайн", offOnline.subtitle)
        assertFalse(com.quicbraslet.android.widget.BrasletTileFormatter.shouldStopOnClick(RuntimeStats.STATE_OFF))

        val offLocal = com.quicbraslet.android.widget.BrasletTileFormatter.resolve(
            state = RuntimeStats.STATE_OFF,
            configuredMode = BrasletConfig.MODE_LOCAL,
            activeProfileName = "",
        )
        assertFalse(offLocal.active)
        assertEquals("Выкл · Локальный", offLocal.subtitle)

        val err = com.quicbraslet.android.widget.BrasletTileFormatter.resolve(
            state = RuntimeStats.STATE_ERROR,
            configuredMode = BrasletConfig.MODE_ONLINE,
            activeProfileName = "",
        )
        assertFalse(err.active)
        assertEquals("Ошибка", err.subtitle)
        assertFalse(com.quicbraslet.android.widget.BrasletTileFormatter.shouldStopOnClick(RuntimeStats.STATE_ERROR))
    }

    @Test
    fun testProfileUriRoundTripRedactionAndQrEncoder() {
        val pin = "a".repeat(64)
        val src = ServerProfile(
            id = "srv_test1",
            name = "Мой EU Сервер",
            euEndpoint = "203.0.113.10:8444",
            mskEndpoint = "203.0.113.20:8443",
            token = "MySecretTok99",
            useTls = true,
            serverSpkiPin = pin,
            builtin = false,
            routeAllApps = false,
        )
        val uri = src.toShareUri()
        assertTrue(uri.startsWith("quicbraslet://v1?"))
        // Secret redaction must scrub token=... inside quicbraslet:// links
        val scrubbed = BrasletConfig.redactSecrets("Imported $uri")
        assertFalse(scrubbed.contains("MySecretTok99"))
        assertTrue(scrubbed.contains("token=[СКРЫТО]"))

        val (parsed, errMsg) = BrasletConfig.parseProfileUri(uri)
        assertEquals("", errMsg)
        assertNotNull(parsed)
        assertEquals("Мой EU Сервер", parsed!!.name)
        assertEquals("203.0.113.10:8444", parsed.euEndpoint)
        assertEquals("203.0.113.20:8443", parsed.mskEndpoint)
        assertEquals("MySecretTok99", parsed.token)
        assertEquals(pin, parsed.serverSpkiPin)
        assertEquals(listOf(pin), parsed.effectiveSpkiPins())
        assertTrue(parsed.effectiveUseTls())
        assertFalse(parsed.routeAllApps)

        // JSON persistence preserves serverSpkiPin and active config exposes it via effectiveSpkiPins()
        val json = BrasletConfig.serializeProfiles(listOf(BrasletConfig.makeBuiltinEuProfile(), parsed))
        val reloaded = BrasletConfig.parseProfiles(json)
        assertNotNull(reloaded)
        val customReloaded = reloaded!!.first { !it.builtin }
        assertEquals(pin, customReloaded.serverSpkiPin)
        assertEquals(listOf(pin), BrasletConfig(profiles = reloaded).withSelectedProfile(customReloaded.id).effectiveSpkiPins())

        // Reject bad scheme, short token, bad pin, and built-in public EU duplicate
        assertNull(BrasletConfig.parseProfileUri("https://example.com/?eu=1.2.3.4:8443&token=12345678").first)
        assertNull(BrasletConfig.parseProfileUri("quicbraslet://v1?eu=1.2.3.4:8443&token=short").first)
        assertNull(BrasletConfig.parseProfileUri("quicbraslet://v1?eu=1.2.3.4:8443&token=12345678&pin=deadbeef").first)
        assertNull(BrasletConfig.parseProfileUri("quicbraslet://v1?eu=${BrasletConfig.PUBLIC_EU_ENDPOINT}&token=${BrasletConfig.PUBLIC_QUIC_TOKEN}").first)

        // Offline ISO/IEC 18004 QR encoder handles both short (V1) and full URI with SPKI pin (V8+)
        val qSmall = QrCodeEncoder.encode("Hello")
        assertEquals(21, qSmall.size)
        assertTrue(qSmall[0][0] && qSmall[3][3] && !qSmall[1][1]) // top-left finder
        val qUri = QrCodeEncoder.encode(uri)
        assertTrue(qUri.size >= 45)
        assertEquals(qUri.size, qUri[0].size)
        // Dark module invariant at (size - 8, 8)
        assertTrue(qUri[qUri.size - 8][8])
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
