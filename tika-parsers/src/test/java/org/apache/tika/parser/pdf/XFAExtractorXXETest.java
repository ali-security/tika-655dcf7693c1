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
package org.apache.tika.parser.pdf;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.concurrent.atomic.AtomicInteger;

import javax.xml.stream.XMLStreamException;

import org.apache.tika.metadata.Metadata;
import org.apache.tika.parser.ParseContext;
import org.apache.tika.sax.ToXMLContentHandler;
import org.apache.tika.sax.XHTMLContentHandler;
import org.junit.Test;

/**
 * XXE via a crafted XFA form inside a PDF: the XFA stream is read with the
 * StAX factory from the {@link ParseContext}, which defaults to
 * {@link org.apache.tika.utils.XMLReaderUtils#getXMLInputFactory()}.
 * <p>
 * Every check runs twice: with the StAX implementation found on the classpath,
 * and with the JDK's built-in implementation, which silently ignores a resolver
 * result of an unexpected type (CVE-2025-54988).
 *
 * @see <a href="https://nvd.nist.gov/vuln/detail/CVE-2025-66516">CVE-2025-66516</a>
 */
public class XFAExtractorXXETest {

    private static final String SECRET = "tika-xfa-xxe-secret-2c9e41a7";

    private static final String STAX_FACTORY_PROPERTY = "javax.xml.stream.XMLInputFactory";

    private static final String JDK_STAX_FACTORY = "com.sun.xml.internal.stream.XMLInputFactoryImpl";

    private static final boolean[] JDK_STAX = new boolean[]{ false, true };

    @Test
    public void testXFAStillExtractsText() throws Exception {
        for (boolean jdkStax : JDK_STAX) {
            String content = extract(xfa("", "hello xfa"), jdkStax);
            assertTrue(content, content.contains("hello xfa"));
        }
    }

    @Test(timeout = 60000)
    public void testXFAExternalEntityDoesNotDiscloseLocalFile() throws Exception {
        File secretFile = File.createTempFile("tika-xfa-xxe-", ".txt");
        try {
            Files.write(secretFile.toPath(), SECRET.getBytes(StandardCharsets.UTF_8));
            String xfa = xfa("<!DOCTYPE xdp [<!ENTITY xxe SYSTEM \"" + secretFile.toURI() + "\">]>", "&xxe;");
            for (boolean jdkStax : JDK_STAX) {
                String content = extract(xfa, jdkStax);
                assertFalse("XFA extraction disclosed a local file via an external entity (jdk StAX="
                        + jdkStax + "): " + content, content.contains(SECRET));
            }
        } finally {
            secretFile.delete();
        }
    }

    @Test(timeout = 60000)
    public void testXFAExternalEntityDoesNotConnect() throws Exception {
        for (boolean jdkStax : JDK_STAX) {
            ServerSocket serverSocket = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
            AtomicInteger connections = new AtomicInteger();
            Thread acceptor = startAcceptor(serverSocket, connections);
            String url = "http://127.0.0.1:" + serverSocket.getLocalPort() + "/xfa";
            try {
                extract(xfa("<!DOCTYPE xdp [<!ENTITY xxe SYSTEM \"" + url + "\">]>", "&xxe;"), jdkStax);
                extract(xfa("<!DOCTYPE xdp SYSTEM \"" + url + "\">", "text"), jdkStax);
                extract(xfa("<!DOCTYPE xdp [<!ENTITY % pe SYSTEM \"" + url + "\">%pe;]>", "text"), jdkStax);
            } finally {
                serverSocket.close();
                acceptor.join(5000);
            }
            assertEquals("XFA extraction fetched an external resource (jdk StAX=" + jdkStax + ")",
                    0, connections.get());
        }
    }

    private static String xfa(String doctype, String text) {
        return "<?xml version=\"1.0\"?>" + doctype +
                "<xdp:xdp xmlns:xdp=\"http://ns.adobe.com/xdp/\">" +
                "<template xmlns=\"http://www.xfa.org/schema/xfa-template/3.3/\">" +
                "<subform name=\"form1\"><draw name=\"d\"><value><text>" + text + "</text></value></draw></subform>" +
                "</template></xdp:xdp>";
    }

    private static String extract(String xfa, boolean jdkStax) throws Exception {
        String previousFactory = System.getProperty(STAX_FACTORY_PROPERTY);
        if (jdkStax) {
            System.setProperty(STAX_FACTORY_PROPERTY, JDK_STAX_FACTORY);
        }
        ToXMLContentHandler handler = new ToXMLContentHandler();
        Metadata metadata = new Metadata();
        XHTMLContentHandler xhtml = new XHTMLContentHandler(handler, metadata);
        xhtml.startDocument();
        try {
            new XFAExtractor().extract(new ByteArrayInputStream(xfa.getBytes(StandardCharsets.UTF_8)),
                    xhtml, metadata, new ParseContext());
            xhtml.endDocument();
        } catch (XMLStreamException e) {
            //AbstractPDF2XHTML records this and falls back to AcroForm;
            //fine as long as nothing external was read
        } catch (RuntimeException e) {
            //woodstox reports parse errors lazily as unchecked exceptions
        } finally {
            if (jdkStax) {
                if (previousFactory == null) {
                    System.clearProperty(STAX_FACTORY_PROPERTY);
                } else {
                    System.setProperty(STAX_FACTORY_PROPERTY, previousFactory);
                }
            }
        }
        return handler.toString();
    }

    //counts connection attempts; every socket is closed at once so a vulnerable parser fails fast
    private static Thread startAcceptor(final ServerSocket serverSocket, final AtomicInteger connections) {
        Thread thread = new Thread(new Runnable() {
            @Override
            public void run() {
                while (!serverSocket.isClosed()) {
                    try {
                        Socket socket = serverSocket.accept();
                        connections.incrementAndGet();
                        socket.close();
                    } catch (IOException e) {
                        //the server socket was closed
                    }
                }
            }
        }, "XFAExtractorXXETest-connection-probe");
        thread.setDaemon(true);
        thread.start();
        return thread;
    }
}
