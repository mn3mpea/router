package com.router.control

import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import java.net.InetSocketAddress
import java.util.Collections

/**
 * Runs the client against a stand-in for the H188A web interface, so the login handshake,
 * the XML parsing and the exact POST bodies are checked without a real router.
 */
class RouterClientTest {

    private lateinit var server: HttpServer
    private var port = 0
    private val posts: MutableList<Pair<String, String>> = Collections.synchronizedList(ArrayList())
    private var loginPosts = 0
    private var expireSession = false

    private val devicesXml = """
        <ajax_response_xml_root><OBJ_ACCESSDEV_ID>
        <Instance><ParaName>_InstID</ParaName><ParaValue>1</ParaValue>
        <ParaName>MACAddress</ParaName><ParaValue>AA:BB:CC:DD:EE:01</ParaValue>
        <ParaName>IPAddress</ParaName><ParaValue>192.168.1.5</ParaValue>
        <ParaName>HostName</ParaName><ParaValue>Phone</ParaValue>
        <ParaName>Active</ParaName><ParaValue>1</ParaValue></Instance>
        <Instance><ParaName>_InstID</ParaName><ParaValue>2</ParaValue>
        <ParaName>MACAddress</ParaName><ParaValue>AA:BB:CC:DD:EE:02</ParaValue>
        <ParaName>IPAddress</ParaName><ParaValue>192.168.1.7</ParaValue>
        <ParaName>HostName</ParaName><ParaValue>Laptop</ParaValue>
        <ParaName>Active</ParaName><ParaValue>1</ParaValue></Instance>
        </OBJ_ACCESSDEV_ID></ajax_response_xml_root>
    """.trimIndent()

    private val macFilterXml = """
        <ajax_response_xml_root><OBJ_MACFILTER_ID>
        <Instance><ParaName>_InstID</ParaName><ParaValue>3</ParaValue>
        <ParaName>MACAddress</ParaName><ParaValue>AA:BB:CC:DD:EE:02</ParaValue>
        <ParaName>Name</ParaName><ParaValue>Blocked</ParaValue></Instance>
        </OBJ_MACFILTER_ID></ajax_response_xml_root>
    """.trimIndent()

    private val dslXml = """
        <ajax_response_xml_root><OBJ_DSLINTERFACE_ID><Instance>
        <ParaName>Downstream_current_rate</ParaName><ParaValue>24576</ParaValue>
        <ParaName>Upstream_current_rate</ParaName><ParaValue>3072</ParaValue>
        <ParaName>Downstream_noise_margin</ParaName><ParaValue>123</ParaValue>
        <ParaName>Status</ParaName><ParaValue>Up</ParaValue>
        </Instance></OBJ_DSLINTERFACE_ID></ajax_response_xml_root>
    """.trimIndent()

    private val wanXml = """
        <ajax_response_xml_root><OBJ_WAN_ID><Instance>
        <ParaName>ConnStatus</ParaName><ParaValue>Connected</ParaValue>
        <ParaName>UpTime</ParaName><ParaValue>3600</ParaValue>
        </Instance></OBJ_WAN_ID></ajax_response_xml_root>
    """.trimIndent()

    private val wlanBasicXml = """
        <ajax_response_xml_root><OBJ_WLANAD_ID><Instance>
        <ParaName>_InstID</ParaName><ParaValue>1</ParaValue>
        <ParaName>ESSID</ParaName><ParaValue>WE_TEST</ParaValue>
        <ParaName>ESSIDHideEnable</ParaName><ParaValue>0</ParaValue>
        <ParaName>Enable</ParaName><ParaValue>1</ParaValue>
        <ParaName>Channel</ParaName><ParaValue>6</ParaValue>
        <ParaName>BeaconType</ParaName><ParaValue>WPA2PSK</ParaValue>
        </Instance></OBJ_WLANAD_ID></ajax_response_xml_root>
    """.trimIndent()

    private val wlanPskXml = """
        <ajax_response_xml_root><OBJ_WLANPSK_ID><Instance>
        <ParaName>_InstID</ParaName><ParaValue>1.PSK1</ParaValue>
        <ParaName>KeyPassphrase</ParaName><ParaValue>oldpass123</ParaValue>
        </Instance></OBJ_WLANPSK_ID></ajax_response_xml_root>
    """.trimIndent()

    @Before
    fun setUp() {
        server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.createContext("/") { ex -> handle(ex) }
        server.start()
        port = server.address.port
    }

    @After
    fun tearDown() {
        server.stop(0)
    }

    private fun reply(ex: HttpExchange, code: Int, body: String) {
        val bytes = body.toByteArray()
        ex.responseHeaders.add("Content-Type", "text/xml; charset=utf-8")
        ex.sendResponseHeaders(code, bytes.size.toLong())
        ex.responseBody.use { it.write(bytes) }
    }

    private fun handle(ex: HttpExchange) {
        val query = ex.requestURI.rawQuery ?: ""
        val body = ex.requestBody.readBytes().toString(Charsets.UTF_8)
        val viewHtml = "<html><script>var _sessionTmpToken = \"\\x74\\x6f\\x6b\\x65\\x6e\\x31\";</script></html>"

        when {
            query.contains("_tag=login_entry") && ex.requestMethod == "GET" ->
                reply(ex, 200, "{\"sess_token\":\"sess1\",\"lockingTime\":\"0\"}")

            query.contains("_tag=login_token") ->
                reply(ex, 200, "<ajax_response_xml_root>999</ajax_response_xml_root>")

            query.contains("_tag=login_entry") && ex.requestMethod == "POST" -> {
                loginPosts++
                posts.add("login" to body)
                val expected = Zte.sha256("secret" + "999")
                if (body.contains("Password=$expected")) {
                    reply(ex, 200, "{\"login_need_refresh\":true,\"sess_token\":\"sess2\"}")
                } else {
                    reply(ex, 200, "{\"loginErrMsg\":\"bad password\",\"login_need_refresh\":false}")
                }
            }

            query.contains("_type=menuView") -> reply(ex, 200, viewHtml)

            query.contains("_tag=menuData") && ex.requestMethod == "GET" -> {
                if (expireSession) {
                    reply(ex, 200, "<html>SessionTimeout</html>")
                } else {
                    val tag = query.substringAfter("_tag=")
                    val xml = when {
                        tag.startsWith("accessdev_ssiddev_lua.lua") -> devicesXml
                        tag.startsWith("accessdev_landev") -> "<ajax_response_xml_root></ajax_response_xml_root>"
                        tag.startsWith("wlan_macfilter_lua.lua") -> macFilterXml
                        tag.startsWith("dsl_interface_status_lua.lua") -> dslXml
                        tag.startsWith("wan_internet_lua.lua") -> wanXml
                        tag.startsWith("wlan_wlanbasicadconf_lua.lua") -> wlanBasicXml
                        tag.startsWith("wlan_wlanpsk_lua.lua") -> wlanPskXml
                        else -> "<ajax_response_xml_root></ajax_response_xml_root>"
                    }
                    reply(ex, 200, xml)
                }
            }

            query.contains("_tag=menuData") && ex.requestMethod == "POST" -> {
                posts.add(query.substringAfter("_tag=") to body)
                reply(ex, 200, "<ajax_response_xml_root><IF_ERRORSTR>SUCC</IF_ERRORSTR></ajax_response_xml_root>")
            }

            else -> reply(ex, 200, "<html>ok</html>")
        }
    }

    private fun client() = ZteClient("127.0.0.1:$port", "admin", "secret")

    @Test
    fun loginListsDevicesAndShowsSpeed() {
        val c = client()
        c.connect()
        assertEquals(ZteClient.Mode.LUA, c.mode)

        val devices = c.devices()
        assertEquals(2, devices.size)
        val phone = devices.first { it.mac == "aa:bb:cc:dd:ee:01" }
        assertEquals("Phone", phone.name)
        assertEquals("192.168.1.5", phone.ip)
        assertTrue(devices.first { it.mac == "aa:bb:cc:dd:ee:02" }.blocked)

        val line = c.lineStatus()
        assertEquals(24576L, line.downKbps)
        assertEquals(3072L, line.upKbps)
        assertTrue(line.wanConnected)

        val bands = c.bands()
        assertEquals(1, bands.size)
        assertEquals("WE_TEST", bands[0].ssid)
    }

    @Test
    fun blockAndWifiSendTheRightFields() {
        val c = client()
        c.connect()
        c.setBlocked("aa:bb:cc:dd:ee:09", true, "Test")

        val block = posts.first { it.first.startsWith("wlan_macfilter_lua.lua") }.second
        assertTrue(block.contains("IF_ACTION=Apply"))
        assertTrue(block.contains("MACAddress=aa%3Abb%3Acc%3Add%3Aee%3A09"))
        assertTrue(block.contains("_sessionTOKEN=token1"))

        c.setWifi("1", "NewNet", "newpass123", true)
        val ssid = posts.filter { it.first.startsWith("wlan_wlanbasicadconf_lua.lua") }.last().second
        assertTrue(ssid.contains("ESSID=NewNet"))
        assertTrue(ssid.contains("ESSIDHideEnable=1"))
        assertTrue(ssid.contains("BeaconType=WPA2PSK"))
        val psk = posts.filter { it.first.startsWith("wlan_wlanpsk_lua.lua") }.last().second
        assertTrue(psk.contains("KeyPassphrase=newpass123"))
    }

    @Test
    fun wrongPasswordIsNotRetried() {
        val c = ZteClient("127.0.0.1:$port", "admin", "wrong")
        try {
            c.connect()
            throw AssertionError("expected an auth failure")
        } catch (e: RouterError) {
            assertEquals(ErrKind.AUTH, e.kind)
        }
        assertEquals(1, loginPosts)
    }

    @Test
    fun expiredSessionIsReported() {
        val c = client()
        c.connect()
        expireSession = true
        try {
            c.devices()
            throw AssertionError("expected a session error")
        } catch (e: RouterError) {
            assertEquals(ErrKind.SESSION, e.kind)
        }
    }

    @Test
    fun parsers() {
        assertEquals(
            "aa:bb:cc:dd:ee:01",
            Zte.normMac("AA-BB-CC-DD-EE-01")
        )
        assertEquals("token1", Zte.tmpToken("<script>var _sessionTmpToken = \"\\x74\\x6f\\x6b\\x65\\x6e\\x31\";</script>"))
        assertEquals(null, Zte.errorOf("<IF_ERRORSTR>SUCC</IF_ERRORSTR>"))
        assertEquals("1", Zte.errorOf("<IF_ERRORSTR>1</IF_ERRORSTR>"))
        assertEquals("a<b", Zte.unescape("a&lt;b"))
    }
}
