/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tika.utils;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.StringWriter;
import java.net.ConnectException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Locale;
import java.util.NoSuchElementException;
import java.util.concurrent.atomic.AtomicInteger;

import javax.xml.XMLConstants;
import javax.xml.parsers.SAXParser;
import javax.xml.parsers.SAXParserFactory;
import javax.xml.stream.XMLEventReader;
import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLStreamConstants;
import javax.xml.stream.XMLStreamException;
import javax.xml.stream.XMLStreamReader;

import org.apache.tika.parser.ParseContext;
import org.apache.tika.sax.OfflineContentHandler;
import org.apache.tika.sax.ToTextContentHandler;
import org.junit.AfterClass;
import org.junit.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;
import org.xml.sax.InputSource;
import org.xml.sax.SAXException;
import org.xml.sax.XMLReader;
import org.xml.sax.helpers.DefaultHandler;

/**
 * Class to test that XMLReaderUtils defends against xxe and billion laughs.
 * <p>
 * Different versions and different implementations vary. This is not a fully comprehensive set of tests.
 * <p>
 * Please add more.
 *
 * @see <a href="https://nvd.nist.gov/vuln/detail/CVE-2025-66516">CVE-2025-66516</a>
 * @see <a href="https://nvd.nist.gov/vuln/detail/CVE-2018-11796">CVE-2018-11796</a>
 */
public class XMLReaderUtilsTest {

    private static final Locale defaultLocale = Locale.getDefault();
    static {
        //tests on content of Exception msgs require specifying locale.
        //even this, though is not sufficient for the billion laughs tests ?!
        Locale.setDefault(Locale.US);
    }
    private static final String EXTERNAL_DTD_SIMPLE_FILE = "<?xml version=\"1.0\" standalone=\"no\"?><!DOCTYPE foo SYSTEM \"tutorials.dtd\"><foo/>";
    private static final String EXTERNAL_DTD_SIMPLE_URL = "<?xml version=\"1.0\" standalone=\"no\"?><!DOCTYPE foo SYSTEM \"http://127.234.172.38:7845/bar\"><foo/>";
    private static final String EXTERNAL_ENTITY =  "<!DOCTYPE foo [" + " <!ENTITY bar SYSTEM \"http://127.234.172.38:7845/bar\">" +
            " ]><foo>&bar;</foo>";
    private static final String EXTERNAL_LOCAL_DTD = "<!DOCTYPE foo [" +
            "<!ENTITY % local_dtd SYSTEM \"file:///usr/local/app/schema.dtd\">" +
            "%local_dtd;]><foo/>";

    private static final String BILLION_LAUGHS_CLASSICAL = "<?xml version=\"1.0\"?>\n" + "<!DOCTYPE lolz [\n" + " <!ENTITY lol \"lol\">\n" + " <!ELEMENT lolz (#PCDATA)>\n" +
            " <!ENTITY lol1 \"&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;\">\n" + " <!ENTITY lol2 \"&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;\">\n" +
            " <!ENTITY lol3 \"&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;\">\n" +
            " <!ENTITY lol4 \"&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;\">\n" +
            " <!ENTITY lol5 \"&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;\">\n" +
            " <!ENTITY lol6 \"&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;\">\n" +
            " <!ENTITY lol7 \"&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;\">\n" +
            " <!ENTITY lol8 \"&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;\">\n" +
            " <!ENTITY lol9 \"&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;\">\n" + "]>\n" + "<lolz>&lol9;</lolz>";

    private static String BILLION_LAUGHS_VARIANT;

    static {
        StringBuilder entity = new StringBuilder();
        for (int i = 0; i < 1000000; i++) {
            entity.append("a");
        }
        StringBuilder xml = new StringBuilder();
        xml.append("<?xml version=\"1.0\"?>\n" + "<!DOCTYPE kaboom [\n" + "  <!ENTITY a \"");
        xml.append(entity.toString());
        xml.append("\">]>" + "<kaboom>");
        for (int i = 0; i < 100000; i++) {
            xml.append("&a;");
        }
        xml.append("</kaboom>");
        BILLION_LAUGHS_VARIANT = xml.toString();
    }

    private static final String[] EXTERNAL_ENTITY_XMLS = new String[]{ EXTERNAL_DTD_SIMPLE_FILE, EXTERNAL_DTD_SIMPLE_URL,
            EXTERNAL_ENTITY, EXTERNAL_LOCAL_DTD };

    private static final String[] BILLION_LAUGHS = new String[]{ BILLION_LAUGHS_CLASSICAL, BILLION_LAUGHS_VARIANT };

    private static final String SECRET = "tika-xxe-secret-6f1d0b6c";

    //CVE-2018-11761: nested entities, 1 + 10 = 11 entity expansions
    private static final String NESTED_ENTITIES_TWO_LEVELS = "<?xml version=\"1.0\"?>\n" + "<!DOCTYPE lolz [\n" +
            " <!ENTITY lol \"lol\">\n" +
            " <!ENTITY lol1 \"&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;\">\n" + "]>\n" + "<lolz>&lol1;</lolz>";

    //CVE-2018-11761: nested entities, 1 + 10 + 100 = 111 entity expansions. That is far below
    //the JDK's own built-in limit (64000), but above the limit applied by XMLReaderUtils.
    private static final String NESTED_ENTITIES_THREE_LEVELS = "<?xml version=\"1.0\"?>\n" + "<!DOCTYPE lolz [\n" +
            " <!ENTITY lol \"lol\">\n" +
            " <!ENTITY lol1 \"&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;\">\n" +
            " <!ENTITY lol2 \"&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;\">\n" + "]>\n" +
            "<lolz>&lol2;</lolz>";

    private static final int DEFAULT_MAX_ENTITY_EXPANSIONS = 20;

    @AfterClass
    public static void tearDown() {
        Locale.setDefault(defaultLocale);
    }

    //make sure that SAX parsing with the OfflineContentHandler actually defends against external entities
    @Test
    public void testSAX() throws Exception {
        for (String xml : EXTERNAL_ENTITY_XMLS) {
            try {
                parseSAX(xml, new ToTextContentHandler());
            } catch (ConnectException e) {
                fail("Parser tried to access resource: " + xml + " " + e);
            }
        }
    }

    @Test
    public void testDOM() throws Exception {
        for (String xml : EXTERNAL_ENTITY_XMLS) {
            try {
                buildDOM(xml);
            } catch (ConnectException e) {
                fail("Parser tried to access resource: " + xml + " " + e);
            }
        }
    }

    @Test
    public void testStax() throws Exception {
        for (String xml : EXTERNAL_ENTITY_XMLS) {
            try {
                XMLInputFactory xmlInputFactory = XMLReaderUtils.getXMLInputFactory();
                XMLEventReader reader = xmlInputFactory.createXMLEventReader(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
                StringBuilder sb = new StringBuilder();
                while (reader.hasNext()) {
                    sb.append(reader.next());
                }
                if (sb.toString().contains("Exception scanning External")) {
                    fail("tried to read external dtd");
                }
            } catch (XMLStreamException e) {
                fail("StreamException: " + xml + " " + e);
            } catch (NoSuchElementException e) {
                if (e.getMessage() != null) {
                    if (e.getMessage().contains("Connection refused")) {
                        fail("Vulnerable to ssrf via url: " + xml + " " + e);
                    } else if (e.getMessage().contains("No such file")) {
                        fail("Vulnerable to local file read via external entity/dtd: " + xml + " " + e);
                    }
                }
            }
        }
    }

    @Test
    public void testSAXBillionLaughs() throws Exception {
        for (String xml : BILLION_LAUGHS) {
            try {
                parseSAX(xml, new ToTextContentHandler());
            } catch (SAXException e) {
                limitCheck(e);
            }
        }
    }

    @Test
    public void testDOMBillionLaughs() throws Exception {
        //confirm that ExpandEntityReferences has been set to false.

        //some implementations ignore the expandEntityReferences=false, and we are still
        //protected by the "The parser has encountered more than "64000" entity expansions" SAXException.
        //We need to check for either: empty content and no exception, or this SAXException
        for (String xml : BILLION_LAUGHS) {
            Document doc = null;
            try {
                doc = buildDOM(xml);
            } catch (SAXException e) {
                limitCheck(e);
                continue;
            }
            NodeList nodeList = doc.getChildNodes();
            StringBuilder sb = new StringBuilder();
            dumpChildren(nodeList, sb);
            assertEquals(sb.toString(), 0, sb
                    .toString()
                    .trim()
                    .length());
        }
    }

    private void dumpChildren(NodeList nodeList, StringBuilder sb) {
        for (int i = 0; i < nodeList.getLength(); i++) {
            Node n = nodeList.item(i);
            String txt = n.getTextContent();
            if (txt != null) {
                sb.append(txt);
            }
        }
    }

    @Test
    public void testStaxBillionLaughs() throws Exception {
        /*
            Turning off dtd support of the XMLInputFactory in XMLReaderUtils turns off entity expansions and
            causes a "NoSuchElementException" with the "'lol9' was referenced but not declared" message with this line:
                    tryToSetStaxProperty(factory, XMLInputFactory.SUPPORT_DTD, false);
            If that line doesn't exist, then we get a
            NoSuchElementException with: "The parser has encountered more than "64000" entity expansions in this document; this is the limit imposed by the JDK."
         */

        for (String xml : BILLION_LAUGHS) {
            XMLInputFactory xmlInputFactory = XMLReaderUtils.getXMLInputFactory();
            XMLEventReader reader = xmlInputFactory.createXMLEventReader(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
            try {
                while (reader.hasNext()) {
                    reader.next();
                }
            } catch (NoSuchElementException e) {
                //full message on temurin-17: The entity "lol9" was referenced, but not declared.
                String msg = e.getLocalizedMessage();

                if (msg != null) {
                    if (msg.contains("referenced") && msg.contains("not declared")) {
                        continue;
                    } else if (msg.contains("JAXP00010001")) {
                        continue;
                    }
                }
                throw e;

            }
        }
    }

    //CVE-2025-54988: some StAX implementations silently ignore a resolver
    //result of an unexpected type (e.g. a String) and then fetch the entity themselves
    @Test
    public void testStaxResolverReturnsEmptyStream() throws Exception {
        XMLInputFactory factory = XMLReaderUtils.getXMLInputFactory();
        Object resolved = factory.getXMLResolver().resolveEntity(null, "file:///etc/passwd", null, null);
        assertTrue("StAX resolver must return an InputStream, not: " + resolved, resolved instanceof InputStream);
        assertEquals(-1, ((InputStream) resolved).read());
    }

    @Test
    public void testStaxFactoryDisablesDTDs() throws Exception {
        XMLInputFactory factory = XMLReaderUtils.getXMLInputFactory();
        assertEquals(Boolean.FALSE, factory.getProperty(XMLInputFactory.SUPPORT_DTD));
        assertEquals(Boolean.FALSE, factory.getProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES));
    }

    @Test(timeout = 60000)
    public void testStaxExternalEntityDoesNotDiscloseLocalFile() throws Exception {
        File secretFile = createSecretFile();
        try {
            String text = readStaxText(fileEntityXML(secretFile));
            assertFalse("StAX parser disclosed a local file via an external entity: " + text,
                    text.contains(SECRET));
        } finally {
            secretFile.delete();
        }
    }

    @Test(timeout = 60000)
    public void testStaxExternalDTDDoesNotConnect() throws Exception {
        ConnectionProbe probe = new ConnectionProbe();
        int connections;
        try {
            readStaxText(externalDTDXML(probe));
        } finally {
            connections = probe.close();
        }
        assertEquals("StAX parser fetched an external DTD", 0, connections);
    }

    @Test(timeout = 60000)
    public void testStaxExternalGeneralEntityDoesNotConnect() throws Exception {
        ConnectionProbe probe = new ConnectionProbe();
        int connections;
        try {
            readStaxText(externalGeneralEntityXML(probe));
        } finally {
            connections = probe.close();
        }
        assertEquals("StAX parser fetched an external general entity", 0, connections);
    }

    @Test(timeout = 60000)
    public void testStaxExternalParameterEntityDoesNotConnect() throws Exception {
        ConnectionProbe probe = new ConnectionProbe();
        int connections;
        try {
            readStaxText(externalParameterEntityXML(probe));
        } finally {
            connections = probe.close();
        }
        assertEquals("StAX parser fetched an external parameter entity", 0, connections);
    }

    @Test(timeout = 60000)
    public void testSAXExternalEntitiesAreNotResolved() throws Exception {
        File secretFile = createSecretFile();
        ConnectionProbe probe = new ConnectionProbe();
        int connections;
        try {
            for (String xml : new String[]{ externalDTDXML(probe), externalGeneralEntityXML(probe),
                    externalParameterEntityXML(probe), fileEntityXML(secretFile) }) {
                StringWriter writer = new StringWriter();
                try {
                    parseSAX(xml, new ToTextContentHandler(writer));
                } catch (SAXException e) {
                    //a parse failure is fine as long as nothing external was read
                }
                assertFalse("SAX parser disclosed a local file via an external entity: " + writer,
                        writer.toString().contains(SECRET));
            }
        } finally {
            connections = probe.close();
            secretFile.delete();
        }
        assertEquals("SAX parser fetched an external resource", 0, connections);
    }

    @Test(timeout = 60000)
    public void testDOMExternalEntitiesAreNotResolved() throws Exception {
        File secretFile = createSecretFile();
        ConnectionProbe probe = new ConnectionProbe();
        int connections;
        try {
            for (String xml : new String[]{ externalDTDXML(probe), externalGeneralEntityXML(probe),
                    externalParameterEntityXML(probe), fileEntityXML(secretFile) }) {
                String text = "";
                try {
                    Document doc = buildDOM(xml);
                    text = doc.getDocumentElement().getTextContent();
                } catch (SAXException e) {
                    //a parse failure is fine as long as nothing external was read
                }
                assertFalse("DOM parser disclosed a local file via an external entity: " + text,
                        text != null && text.contains(SECRET));
            }
        } finally {
            connections = probe.close();
            secretFile.delete();
        }
        assertEquals("DOM parser fetched an external resource", 0, connections);
    }

    //CVE-2018-11761: documents with only a few entity expansions are still parsed
    @Test(timeout = 60000)
    public void testEntityExpansionsBelowLimitAreAllowed() throws Exception {
        StringWriter writer = new StringWriter();
        parseSAX(NESTED_ENTITIES_TWO_LEVELS, new ToTextContentHandler(writer));
        assertEquals(30, writer.toString().trim().length());
        buildDOM(NESTED_ENTITIES_TWO_LEVELS);
    }

    //CVE-2018-11761: entity expansion must be limited in SAX parsing
    @Test(timeout = 60000)
    public void testSAXEntityExpansionLimit() throws Exception {
        StringWriter writer = new StringWriter();
        try {
            parseSAX(NESTED_ENTITIES_THREE_LEVELS, new ToTextContentHandler(writer));
            fail("SAX parser expanded nested entities without limit: " + writer.toString().length() + " chars");
        } catch (SAXException e) {
            limitCheck(e);
        }
    }

    //CVE-2018-11761: entity expansion must be limited in XMLReader parsing
    @Test(timeout = 60000)
    public void testXMLReaderEntityExpansionLimit() throws Exception {
        StringWriter writer = new StringWriter();
        XMLReader reader = XMLReaderUtils.getXMLReader();
        reader.setContentHandler(new OfflineContentHandler(new ToTextContentHandler(writer)));
        try {
            reader.parse(new InputSource(new ByteArrayInputStream(
                    NESTED_ENTITIES_THREE_LEVELS.getBytes(StandardCharsets.UTF_8))));
            fail("XMLReader expanded nested entities without limit: " + writer.toString().length() + " chars");
        } catch (SAXException e) {
            limitCheck(e);
        }
    }

    //CVE-2018-11761: entity expansion must be limited in DOM parsing
    @Test(timeout = 60000)
    public void testDOMEntityExpansionLimit() throws Exception {
        try {
            buildDOM(NESTED_ENTITIES_THREE_LEVELS);
            fail("DOM parser expanded nested entities without limit");
        } catch (SAXException e) {
            limitCheck(e);
        }
    }

    //CVE-2018-11761: the default parsers handed out by the ParseContext must be limited too
    @Test(timeout = 60000)
    public void testParseContextEntityExpansionLimit() throws Exception {
        ParseContext context = new ParseContext();
        try {
            context.getSAXParser().parse(new ByteArrayInputStream(
                            NESTED_ENTITIES_THREE_LEVELS.getBytes(StandardCharsets.UTF_8)),
                    new OfflineContentHandler(new DefaultHandler()));
            fail("SAX parser from the ParseContext expanded nested entities without limit");
        } catch (SAXException e) {
            limitCheck(e);
        }
        try {
            context.getDocumentBuilder().parse(new ByteArrayInputStream(
                    NESTED_ENTITIES_THREE_LEVELS.getBytes(StandardCharsets.UTF_8)));
            fail("DOM parser from the ParseContext expanded nested entities without limit");
        } catch (SAXException e) {
            limitCheck(e);
        }
    }

    //CVE-2018-11761: the limit can be configured
    @Test(timeout = 60000)
    public void testSetMaxEntityExpansions() throws Exception {
        try {
            XMLReaderUtils.setMaxEntityExpansions(1000);
            StringWriter writer = new StringWriter();
            parseSAX(NESTED_ENTITIES_THREE_LEVELS, new ToTextContentHandler(writer));
            assertEquals(300, writer.toString().trim().length());
            buildDOM(NESTED_ENTITIES_THREE_LEVELS);

            XMLReaderUtils.setMaxEntityExpansions(5);
            try {
                parseSAX(NESTED_ENTITIES_TWO_LEVELS, new ToTextContentHandler());
                fail("SAX parser ignored the configured entity expansion limit");
            } catch (SAXException e) {
                limitCheck(e);
            }
            try {
                buildDOM(NESTED_ENTITIES_TWO_LEVELS);
                fail("DOM parser ignored the configured entity expansion limit");
            } catch (SAXException e) {
                limitCheck(e);
            }
        } finally {
            XMLReaderUtils.setMaxEntityExpansions(DEFAULT_MAX_ENTITY_EXPANSIONS);
        }
    }

    //CVE-2018-11796: the SAXParserFactory itself must refuse external entities and external DTDs,
    //so that callers that do not wrap their handler in an OfflineContentHandler are protected too
    @Test
    public void testSAXParserFactoryDisablesExternalEntities() throws Exception {
        SAXParserFactory factory = XMLReaderUtils.getSAXParserFactory();
        assertTrue(factory.getFeature(XMLConstants.FEATURE_SECURE_PROCESSING));
        assertFalse(factory.getFeature("http://xml.org/sax/features/external-general-entities"));
        assertFalse(factory.getFeature("http://xml.org/sax/features/external-parameter-entities"));
        assertFalse(factory.getFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd"));
    }

    //CVE-2018-11796: external entities and DTDs must not be read even if the handler is a plain
    //DefaultHandler (no OfflineContentHandler, no entity resolver)
    @Test(timeout = 60000)
    public void testSAXExternalEntitiesAreNotResolvedWithoutOfflineHandler() throws Exception {
        File secretFile = createSecretFile();
        ConnectionProbe probe = new ConnectionProbe();
        int connections;
        try {
            for (String xml : new String[]{ externalDTDXML(probe), externalGeneralEntityXML(probe),
                    externalParameterEntityXML(probe), fileEntityXML(secretFile) }) {
                for (SAXParser parser : new SAXParser[]{ XMLReaderUtils.getSAXParser(),
                        XMLReaderUtils.getSAXParserFactory().newSAXParser() }) {
                    allowExternalAccess(parser);
                    StringWriter writer = new StringWriter();
                    try {
                        parser.parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)),
                                new ToTextContentHandler(writer));
                    } catch (SAXException | IOException e) {
                        //a parse failure is fine as long as nothing external was read
                    }
                    assertFalse("SAX parser disclosed a local file via an external entity: " + writer,
                            writer.toString().contains(SECRET));
                }
            }
        } finally {
            connections = probe.close();
            secretFile.delete();
        }
        assertEquals("SAX parser fetched an external resource", 0, connections);
    }

    //CVE-2018-11796: the entity expansion limit must still apply when a parser is reused
    //for several documents, and on every parser handed out
    @Test(timeout = 60000)
    public void testEntityExpansionLimitSurvivesParserReuse() throws Exception {
        SAXParser parser = XMLReaderUtils.getSAXParser();
        StringWriter writer = new StringWriter();
        parser.parse(new ByteArrayInputStream(NESTED_ENTITIES_TWO_LEVELS.getBytes(StandardCharsets.UTF_8)),
                new OfflineContentHandler(new ToTextContentHandler(writer)));
        assertEquals(30, writer.toString().trim().length());

        XMLReader reader = XMLReaderUtils.getXMLReader();
        reader.setContentHandler(new OfflineContentHandler(new DefaultHandler()));
        for (int i = 0; i < 20; i++) {
            try {
                parser.parse(new ByteArrayInputStream(NESTED_ENTITIES_THREE_LEVELS.getBytes(StandardCharsets.UTF_8)),
                        new OfflineContentHandler(new DefaultHandler()));
                fail("reused SAX parser expanded nested entities without limit on parse " + i);
            } catch (SAXException e) {
                limitCheck(e);
            }
            try {
                reader.parse(new InputSource(new ByteArrayInputStream(
                        NESTED_ENTITIES_THREE_LEVELS.getBytes(StandardCharsets.UTF_8))));
                fail("reused XMLReader expanded nested entities without limit on parse " + i);
            } catch (SAXException e) {
                limitCheck(e);
            }
            try {
                parseSAX(NESTED_ENTITIES_THREE_LEVELS, new ToTextContentHandler());
                fail("SAX parser expanded nested entities without limit on parse " + i);
            } catch (SAXException e) {
                limitCheck(e);
            }
        }
    }

    /**
     * The JDK's built-in parser already refuses external access when secure processing is
     * explicitly enabled, but other parsers (e.g. xerces2) and deployments that set
     * <code>javax.xml.accessExternalDTD</code> do not. Lift that restriction so that the
     * test relies only on the features that XMLReaderUtils sets.
     */
    private static void allowExternalAccess(SAXParser parser) {
        try {
            parser.setProperty(XMLConstants.ACCESS_EXTERNAL_DTD, "all");
        } catch (SAXException e) {
            //not supported by this parser, which then does not restrict external access either
        }
    }

    private void limitCheck(SAXException e) throws SAXException {
        String msg = e.getLocalizedMessage();
        if (msg == null) {
            throw e;
        }

        //depending on the flavor/version of the jdk, entity expansions may be triggered
        // OR entitySizeLimit may be triggered
        //See TIKA-4471
        if (msg.contains("JAXP00010001") || //entity expansions
                msg.contains("JAXP00010003") || //max entity size limit
                msg.contains("JAXP00010004") || //TotalEntitySizeLimit
                msg.contains("entity expansions") ||
                e.getMessage().contains("maxGeneralEntitySizeLimit")) {
            return;
        }
        throw e;
    }

    //SAX parsing as Tika does it: the handler is wrapped in an OfflineContentHandler
    private static void parseSAX(String xml, DefaultHandler handler) throws Exception {
        XMLReaderUtils.getSAXParser().parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)),
                new OfflineContentHandler(handler));
    }

    private static Document buildDOM(String xml) throws Exception {
        return XMLReaderUtils.getDocumentBuilder().parse(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
    }

    /**
     * Reads the document with a StAX reader from {@link XMLReaderUtils#getXMLInputFactory()}
     * and returns all character content. A parse failure ends the read; the content seen
     * so far is returned.
     */
    private static String readStaxText(String xml) throws XMLStreamException {
        XMLStreamReader reader = XMLReaderUtils.getXMLInputFactory()
                .createXMLStreamReader(new ByteArrayInputStream(xml.getBytes(StandardCharsets.UTF_8)));
        StringBuilder sb = new StringBuilder();
        try {
            while (reader.hasNext()) {
                int event = reader.next();
                if (event == XMLStreamConstants.CHARACTERS || event == XMLStreamConstants.CDATA ||
                        event == XMLStreamConstants.SPACE) {
                    sb.append(reader.getText());
                }
            }
        } catch (XMLStreamException e) {
            //a hardened factory rejects the undeclared entity; that is fine as long
            //as nothing external was read
        } finally {
            reader.close();
        }
        return sb.toString();
    }

    private static File createSecretFile() throws IOException {
        File secretFile = File.createTempFile("tika-xxe-", ".txt");
        Files.write(secretFile.toPath(), SECRET.getBytes(StandardCharsets.UTF_8));
        return secretFile;
    }

    private static String fileEntityXML(File file) {
        return "<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM \"" + file.toURI() +
                "\">]><foo>&xxe;</foo>";
    }

    private static String externalDTDXML(ConnectionProbe probe) {
        return "<?xml version=\"1.0\"?><!DOCTYPE foo SYSTEM \"" + probe.url("dtd") + "\"><foo/>";
    }

    private static String externalGeneralEntityXML(ConnectionProbe probe) {
        return "<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY bar SYSTEM \"" + probe.url("entity") +
                "\">]><foo>&bar;</foo>";
    }

    private static String externalParameterEntityXML(ConnectionProbe probe) {
        return "<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY % pe SYSTEM \"" + probe.url("pe") +
                "\">%pe;]><foo/>";
    }

    /**
     * Local listener that counts connection attempts. Every accepted socket is closed
     * at once, so a vulnerable parser fails fast instead of waiting for a response.
     */
    private static class ConnectionProbe implements Runnable {
        private final ServerSocket serverSocket;
        private final AtomicInteger connections = new AtomicInteger();
        private final Thread thread;

        ConnectionProbe() throws IOException {
            serverSocket = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
            thread = new Thread(this, "XMLReaderUtilsTest-connection-probe");
            thread.setDaemon(true);
            thread.start();
        }

        String url(String path) {
            return "http://127.0.0.1:" + serverSocket.getLocalPort() + "/" + path;
        }

        @Override
        public void run() {
            while (!serverSocket.isClosed()) {
                try {
                    Socket socket = serverSocket.accept();
                    connections.incrementAndGet();
                    socket.close();
                } catch (IOException e) {
                    //the probe was closed
                }
            }
        }

        int close() throws InterruptedException {
            try {
                serverSocket.close();
            } catch (IOException e) {
                //swallow
            }
            thread.join(5000);
            return connections.get();
        }
    }
}
