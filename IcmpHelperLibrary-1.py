
import os
from socket import *
import struct
import time
import select

ICMP_CODE_MEANINGS = {
    0: {  
        0: "Echo Reply"
    },
    3: {  
        0: "Destination Network Unreachable",
        1: "Destination Host Unreachable",
        2: "Protocol Unreachable",
        3: "Port Unreachable",
        4: "Fragmentation Needed",
        6: "Destination Network Unknown",
        7: "Destination Host Unknown",
        9: "Network Administratively Prohibited",
        10: "Host Administratively Prohibited",
        13: "Communication Administratively Prohibited"
    },
    11: {  
        0: "Time to Live Exceeded in Transit",
        1: "Fragment Reassembly Time Exceeded"
    }
}

def getIcmpCodeDescription(icmpType, icmpCode):

    if icmpType in ICMP_CODE_MEANINGS:
        if icmpCode in ICMP_CODE_MEANINGS[icmpType]:
            return ICMP_CODE_MEANINGS[icmpType][icmpCode]
        else:
            
            return f"ICMP Type {icmpType} Code {icmpCode}"



class IcmpHelperLibrary:

    class IcmpPacket:

        __icmpTarget = ""               # Remote Host
        __destinationIpAddress = ""     # Remote Host IP Address
        __header = b''                  # Header after byte packing
        __data = b''                    # Data after encoding
        __dataRaw = ""                  # Raw string data before encoding
        __icmpType = 0                  # Valid values are 0-255 (unsigned int, 8 bits)
        __icmpCode = 0                  # Valid values are 0-255 (unsigned int, 8 bits)
        __packetChecksum = 0            # Valid values are 0-65535 (unsigned short, 16 bits)
        __packetIdentifier = 0          # Valid values are 0-65535 (unsigned short, 16 bits)
        __packetSequenceNumber = 0      # Valid values are 0-65535 (unsigned short, 16 bits)
        __ipTimeout = 30
        __ttl = 255                     # Time to live

        __DEBUG_IcmpPacket = False      # Allows for debug output

  
        __stats_totalPackets = 0
        __stats_validReplies = 0
        __stats_minRtt = float('inf')
        __stats_maxRtt = 0
        __stats_totalRtt = 0
        __stats_rttValues = []


        def getIcmpTarget(self):
            return self.__icmpTarget

        def getDataRaw(self):
            return self.__dataRaw

        def getIcmpType(self):
            return self.__icmpType

        def getIcmpCode(self):
            return self.__icmpCode

        def getPacketChecksum(self):
            return self.__packetChecksum

        def getPacketIdentifier(self):
            return self.__packetIdentifier

        def getPacketSequenceNumber(self):
            return self.__packetSequenceNumber

        def getTtl(self):
            return self.__ttl

        def setIcmpTarget(self, icmpTarget):
            self.__icmpTarget = icmpTarget

            # Only attempt to get destination address if it is not whitespace
            if len(self.__icmpTarget.strip()) > 0:
                self.__destinationIpAddress = gethostbyname(self.__icmpTarget.strip())

        def setIcmpType(self, icmpType):
            self.__icmpType = icmpType

        def setIcmpCode(self, icmpCode):
            self.__icmpCode = icmpCode

        def setPacketChecksum(self, packetChecksum):
            self.__packetChecksum = packetChecksum

        def setPacketIdentifier(self, packetIdentifier):
            self.__packetIdentifier = packetIdentifier

        def setPacketSequenceNumber(self, sequenceNumber):
            self.__packetSequenceNumber = sequenceNumber

        def setTtl(self, ttl):
            self.__ttl = ttl

        # Statistics methods
        @classmethod
        def resetPingStatistics(cls):
            cls.__stats_totalPackets = 0
            cls.__stats_validReplies = 0
            cls.__stats_minRtt = float('inf')
            cls.__stats_maxRtt = 0
            cls.__stats_totalRtt = 0
            cls.__stats_rttValues = []

        @classmethod
        def updatePingStatistics(cls, rttMs, isValid):
            cls.__stats_totalPackets += 1
            if isValid:
                cls.__stats_validReplies += 1
                cls.__stats_minRtt = min(cls.__stats_minRtt, rttMs)
                cls.__stats_maxRtt = max(cls.__stats_maxRtt, rttMs)
                cls.__stats_totalRtt += rttMs
                cls.__stats_rttValues.append(rttMs)

        @classmethod
        def getPacketLossPercentage(cls):
            if cls.__stats_totalPackets == 0:
                return 0.0
            return ((cls.__stats_totalPackets - cls.__stats_validReplies) / cls.__stats_totalPackets) * 100

        @classmethod
        def getAverageRtt(cls):
            if cls.__stats_validReplies == 0:
                return 0.0
            return cls.__stats_totalRtt / cls.__stats_validReplies

        @classmethod
        def getMinRtt(cls):
            if cls.__stats_minRtt == float('inf'):
                return 0.0
            return cls.__stats_minRtt

        @classmethod
        def getMaxRtt(cls):
            return cls.__stats_maxRtt

        @classmethod
        def getStats(cls):
            return {
                'totalPackets': cls.__stats_totalPackets,
                'validReplies': cls.__stats_validReplies,
                'minRtt': cls.getMinRtt(),
                'maxRtt': cls.getMaxRtt(),
                'avgRtt': cls.getAverageRtt(),
                'packetLoss': cls.getPacketLossPercentage()
            }


        def __recalculateChecksum(self):
            print("calculateChecksum Started...") if self.__DEBUG_IcmpPacket else 0
            packetAsByteData = b''.join([self.__header, self.__data])
            checksum = 0

            # This checksum function will work with pairs of values with two separate 16 bit segments. Any remaining
            # 16 bit segment will be handled on the upper end of the 32 bit segment.
            countTo = (len(packetAsByteData) // 2) * 2

            # Calculate checksum for all paired segments
            print(f'{"Count":10} {"Value":10} {"Sum":10}') if self.__DEBUG_IcmpPacket else 0
            count = 0
            while count < countTo:
                thisVal = packetAsByteData[count + 1] * 256 + packetAsByteData[count]
                checksum = checksum + thisVal
                checksum = checksum & 0xffffffff        # Capture 16 bit checksum as 32 bit value
                print(f'{count:10} {hex(thisVal):10} {hex(checksum):10}') if self.__DEBUG_IcmpPacket else 0
                count = count + 2

            # Calculate checksum for remaining segment (if there are any)
            if countTo < len(packetAsByteData):
                thisVal = packetAsByteData[len(packetAsByteData) - 1]
                checksum = checksum + thisVal
                checksum = checksum & 0xffffffff        # Capture as 32 bit value
                print(count, "\t", hex(thisVal), "\t", hex(checksum)) if self.__DEBUG_IcmpPacket else 0

            # Add 1's Complement Rotation to original checksum
            checksum = (checksum >> 16) + (checksum & 0xffff)   # Rotate and add to base 16 bits
            checksum = (checksum >> 16) + checksum              # Rotate and add

            answer = ~checksum                  # Invert bits
            answer = answer & 0xffff            # Trim to 16 bit value
            answer = answer >> 8 | (answer << 8 & 0xff00)
            print("Checksum: ", hex(answer)) if self.__DEBUG_IcmpPacket else 0

            self.setPacketChecksum(answer)

        def __packHeader(self):
            # The following header is based on http://www.networksorcery.com/enp/protocol/icmp/msg8.htm
            # Type = 8 bits
            # Code = 8 bits
            # ICMP Header Checksum = 16 bits
            # Identifier = 16 bits
            # Sequence Number = 16 bits
            self.__header = struct.pack("!BBHHH",
                                   self.getIcmpType(),              #  8 bits / 1 byte  / Format code B
                                   self.getIcmpCode(),              #  8 bits / 1 byte  / Format code B
                                   self.getPacketChecksum(),        # 16 bits / 2 bytes / Format code H
                                   self.getPacketIdentifier(),      # 16 bits / 2 bytes / Format code H
                                   self.getPacketSequenceNumber()   # 16 bits / 2 bytes / Format code H
                                   )

        def __encodeData(self):
            data_time = struct.pack("!d", time.time())               # Used to track overall round trip time
                                                                     # time.time() creates a 64 bit value of 8 bytes
            dataRawEncoded = self.getDataRaw().encode("utf-8")

            self.__data = data_time + dataRawEncoded

        def __packAndRecalculateChecksum(self):
            # Checksum is calculated with the following sequence to confirm data in up to date
            self.__packHeader()                 # packHeader() and encodeData() transfer data to their respective bit
                                                # locations, otherwise, the bit sequences are empty or incorrect.
            self.__encodeData()
            self.__recalculateChecksum()        # Result will set new checksum value
            self.__packHeader()                 # Header is rebuilt to include new checksum value

        def __validateIcmpReplyPacketWithOriginalPingData(self, icmpReplyPacket):
            # Hint: Work through comparing each value and identify if this is a valid response.
            
            isValid = True
            
            # Compare Sequence Number
            expectedSeqNum = self.getPacketSequenceNumber()
            actualSeqNum = icmpReplyPacket.getIcmpSequenceNumber()
            seqNumMatch = expectedSeqNum == actualSeqNum
            icmpReplyPacket.setIcmpSequenceNumber_isValid(seqNumMatch)
            if not seqNumMatch:
                isValid = False
            print(f"Sequence Number - Expected: {expectedSeqNum}, Actual: {actualSeqNum}, Match: {seqNumMatch}")
            
            # Compare Packet Identifier
            expectedId = self.getPacketIdentifier()
            actualId = icmpReplyPacket.getIcmpIdentifier()
            idMatch = expectedId == actualId
            icmpReplyPacket.setIcmpIdentifier_isValid(idMatch)
            if not idMatch:
                isValid = False
            print(f"Packet Identifier - Expected: {expectedId}, Actual: {actualId}, Match: {idMatch}")
            
            # Compare Raw Data
            expectedData = self.getDataRaw()
            actualData = icmpReplyPacket.getIcmpData()
            dataMatch = expectedData == actualData
            icmpReplyPacket.setIcmpData_isValid(dataMatch)
            if not dataMatch:
                isValid = False
            print(f"Raw Data - Expected: {expectedData}, Actual: {actualData}, Match: {dataMatch}")
            
            # Compare Checksum 
            receivedChecksum = icmpReplyPacket.getIcmpHeaderChecksum()
            checksumValid = receivedChecksum != 0
            icmpReplyPacket.setIcmpHeaderChecksum_isValid(checksumValid)
            if not checksumValid:
                isValid = False
            print(f"ICMP Checksum - Expected: non-zero, Actual: {receivedChecksum}, Match: {checksumValid}")
            
         
            # Compare ICMP Type 
            expectedType = self.getIcmpType()
            actualType = icmpReplyPacket.getIcmpType()
            typeMatch = expectedType == 8 and actualType == 0
            if not typeMatch:
                isValid = False
            print(f"ICMP Type - Expected: 8, Actual: {actualType} (Echo Reply expected 0), Match: {typeMatch}")
            
            # Compare ICMP Code 
            expectedCode = self.getIcmpCode()
            actualCode = icmpReplyPacket.getIcmpCode()
            codeMatch = expectedCode == actualCode
            if not codeMatch:
                isValid = False
            print(f"ICMP Code - Expected: {expectedCode}, Actual: {actualCode}, Match: {codeMatch}")
            
            # Compare Echoed Send Timestamp 
            expectedTimestamp = icmpReplyPacket.getDateTimeSent()
         
            currentTime = time.time()
            timestampValid = (currentTime - expectedTimestamp) >= 0 and (currentTime - expectedTimestamp) < 60
            if not timestampValid:
                isValid = False
            print(f"Echoed Timestamp - Expected: recent, Actual: {expectedTimestamp:.6f}, Match: {timestampValid}")
            
            icmpReplyPacket.setIsValidResponse(isValid)


        def buildPacket_echoRequest(self, packetIdentifier, packetSequenceNumber):
            self.setIcmpType(8)
            self.setIcmpCode(0)
            self.setPacketIdentifier(packetIdentifier)
            self.setPacketSequenceNumber(packetSequenceNumber)
            self.__dataRaw = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
            self.__packAndRecalculateChecksum()

        def sendEchoRequest(self):
            if len(self.__icmpTarget.strip()) <= 0 | len(self.__destinationIpAddress.strip()) <= 0:
                self.setIcmpTarget("127.0.0.1")

            print("Pinging (" + self.__icmpTarget + ") " + self.__destinationIpAddress)

            mySocket = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP)
            mySocket.settimeout(self.__ipTimeout)
            mySocket.bind(("", 0))
            mySocket.setsockopt(IPPROTO_IP, IP_TTL, struct.pack('I', self.getTtl()))  # Unsigned int - 4 bytes
            try:
                mySocket.sendto(b''.join([self.__header, self.__data]), (self.__destinationIpAddress, 0))
                timeLeft = 30
                pingStartTime = time.time()
                startedSelect = time.time()
                whatReady = select.select([mySocket], [], [], timeLeft)
                endSelect = time.time()
                howLongInSelect = (endSelect - startedSelect)
                if whatReady[0] == []:  # Timeout
                    print("  *        *        *        *        *    Request timed out.")
                recvPacket, addr = mySocket.recvfrom(1024)  # recvPacket - bytes object representing data received
                # addr  - address of socket sending data
                timeReceived = time.time()
                timeLeft = timeLeft - howLongInSelect
                if timeLeft <= 0:
                    print("  *        *        *        *        *    Request timed out (By no remaining time left).")

                else:
                    # Fetch the ICMP type and code from the received packet
                    icmpType, icmpCode = recvPacket[20:22]

                    if icmpType == 11:                         
                        icmpDescription = getIcmpCodeDescription(icmpType, icmpCode)
                        print("  TTL=%d    RTT=%.2f ms    Type=%d    Code=%d (%s)    %s" %
                                (
                                    self.getTtl(),
                                    (timeReceived - pingStartTime) * 1000,
                                    icmpType,
                                    icmpCode,
                                    icmpDescription,
                                    addr[0]
                                )
                              )

                    elif icmpType == 3:                      
                        icmpDescription = getIcmpCodeDescription(icmpType, icmpCode)
                        print("  TTL=%d    RTT=%.2f ms    Type=%d    Code=%d (%s)    %s" %
                                  (
                                      self.getTtl(),
                                      (timeReceived - pingStartTime) * 1000,
                                      icmpType,
                                      icmpCode,
                                      icmpDescription,
                                      addr[0]
                                  )
                              )

                    elif icmpType == 0:                   
                        icmpReplyPacket = IcmpHelperLibrary.IcmpPacket_EchoReply(recvPacket)
                        self.__validateIcmpReplyPacketWithOriginalPingData(icmpReplyPacket)
                        icmpReplyPacket.printResultToConsole(self.getTtl(), timeReceived, addr)
                        return     

                    else:
                        icmpDescription = getIcmpCodeDescription(icmpType, icmpCode)
                        print("  TTL=%d    RTT=%.2f ms    Type=%d    Code=%d (%s)    %s" %
                                  (
                                      self.getTtl(),
                                      (timeReceived - pingStartTime) * 1000,
                                      icmpType,
                                      icmpCode,
                                      icmpDescription,
                                      addr[0]
                                  )
                              )
            except timeout:
                print("  *        *        *        *        *    Request timed out (By Exception).")
            finally:
                mySocket.close()

        def printIcmpPacketHeader_hex(self):
            print("Header Size: ", len(self.__header))
            for i in range(len(self.__header)):
                print("i=", i, " --> ", self.__header[i:i+1].hex())

        def printIcmpPacketData_hex(self):
            print("Data Size: ", len(self.__data))
            for i in range(len(self.__data)):
                print("i=", i, " --> ", self.__data[i:i + 1].hex())

        def printIcmpPacket_hex(self):
            print("Printing packet in hex...")
            self.printIcmpPacketHeader_hex()
            self.printIcmpPacketData_hex()

        @staticmethod
        def extractEmbeddedIcmpFields(errorPacket):
                
            embeddedIcmpStart = 20 + 8 + 20  
                
            # Extract identifier 
            identifier = struct.unpack("!H", errorPacket[embeddedIcmpStart + 4:embeddedIcmpStart + 6])[0]
            # Extract sequence number 
            sequenceNumber = struct.unpack("!H", errorPacket[embeddedIcmpStart + 6:embeddedIcmpStart + 8])[0]
                
            return identifier, sequenceNumber


        @classmethod
        def printPingStatistics(cls, host):
            stats = cls.getStats()
            print("\n--- %s ping statistics ---" % host)
            print("%d packets transmitted, %d valid Echo Replies received" % 
                  (stats['totalPackets'], stats['validReplies']))
            print("Packet loss: %.1f%%" % stats['packetLoss'])
            if stats['validReplies'] > 0:
                print("Minimum RTT: %.2f ms" % stats['minRtt'])
                print("Maximum RTT: %.2f ms" % stats['maxRtt'])
                print("Average RTT: %.2f ms" % stats['avgRtt'])

    class IcmpPacket_EchoReply:
    
        __recvPacket = b''
        __isValidResponse = False
        __IcmpIdentifier_isValid = False
        __IcmpSequenceNumber_isValid = False
        __IcmpData_isValid = False
        __IcmpHeaderChecksum_isValid = False

  
        def __init__(self, recvPacket):
            self.__recvPacket = recvPacket


        def getIcmpType(self):
            # Method 1
            # bytes = struct.calcsize("B")        # Format code B is 1 byte
            # return struct.unpack("!B", self.__recvPacket[20:20 + bytes])[0]

            # Method 2
            return self.__unpackByFormatAndPosition("B", 20)

        def getIcmpCode(self):
            # Method 1
            # bytes = struct.calcsize("B")        # Format code B is 1 byte
            # return struct.unpack("!B", self.__recvPacket[21:21 + bytes])[0]

            # Method 2
            return self.__unpackByFormatAndPosition("B", 21)

        def getIcmpHeaderChecksum(self):
            # Method 1
            # bytes = struct.calcsize("H")        # Format code H is 2 bytes
            # return struct.unpack("!H", self.__recvPacket[22:22 + bytes])[0]

            # Method 2
            return self.__unpackByFormatAndPosition("H", 22)

        def getIcmpIdentifier(self):
            # Method 1
            # bytes = struct.calcsize("H")        # Format code H is 2 bytes
            # return struct.unpack("!H", self.__recvPacket[24:24 + bytes])[0]

            # Method 2
            return self.__unpackByFormatAndPosition("H", 24)

        def getIcmpSequenceNumber(self):
            # Method 1
            # bytes = struct.calcsize("H")        # Format code H is 2 bytes
            # return struct.unpack("!H", self.__recvPacket[26:26 + bytes])[0]

            # Method 2
            return self.__unpackByFormatAndPosition("H", 26)

        def getDateTimeSent(self):
            # This accounts for bytes 28 through 35 = 64 bits
            return self.__unpackByFormatAndPosition("d", 28)   # Used to track overall round trip time
                                                               # time.time() creates a 64 bit value of 8 bytes

        def getIcmpData(self):
            # This accounts for bytes 36 to the end of the packet.
            return self.__recvPacket[36:].decode('utf-8')

        def isValidResponse(self):
            return self.__isValidResponse

        def getIcmpIdentifier_isValid(self):
            return self.__IcmpIdentifier_isValid

        def getIcmpSequenceNumber_isValid(self):
            return self.__IcmpSequenceNumber_isValid

        def getIcmpData_isValid(self):
            return self.__IcmpData_isValid

        def getIcmpHeaderChecksum_isValid(self):
            return self.__IcmpHeaderChecksum_isValid


        def setIsValidResponse(self, booleanValue):
            self.__isValidResponse = booleanValue

        def setIcmpIdentifier_isValid(self, booleanValue):
            self.__IcmpIdentifier_isValid = booleanValue

        def setIcmpSequenceNumber_isValid(self, booleanValue):
            self.__IcmpSequenceNumber_isValid = booleanValue

        def setIcmpData_isValid(self, booleanValue):
            self.__IcmpData_isValid = booleanValue

        def setIcmpHeaderChecksum_isValid(self, booleanValue):
            self.__IcmpHeaderChecksum_isValid = booleanValue

      
        def __unpackByFormatAndPosition(self, formatCode, basePosition):
            numberOfbytes = struct.calcsize(formatCode)
            return struct.unpack("!" + formatCode, self.__recvPacket[basePosition:basePosition + numberOfbytes])[0]


        def printResultToConsole(self, ttl, timeReceived, addr):
            bytes = struct.calcsize("d")
            timeSent = struct.unpack("!d", self.__recvPacket[28:28 + bytes])[0]  # Use native byte order
            rttMs = (timeReceived - timeSent) * 1000
            isValid = self.isValidResponse()
            
            # Update statistics
            IcmpHelperLibrary.IcmpPacket.updatePingStatistics(rttMs, isValid)
            
            # Print per-packet result
            validStr = "Valid=True" if isValid else "Valid=False"
            print("TTL=%d  RTT=%.2f    ms Type=%d  Code=%d  (Echo Reply) %s %s" %
                  (
                      ttl,
                      rttMs,
                      self.getIcmpType(),
                      self.getIcmpCode(),
                      addr[0],
                      validStr
                  )
                 )
            
            # If not valid, report which fields failed
            if not isValid:
                if not self.getIcmpSequenceNumber_isValid():
                    print("  Sequence Number mismatch")
                if not self.getIcmpIdentifier_isValid():
                    print("  Identifier mismatch")
                if not self.getIcmpData_isValid():
                    print("  Data mismatch")



    __DEBUG_IcmpHelperLibrary = False                  # Allows for debug output


    def __sendIcmpEchoRequest(self, host):
        print("sendIcmpEchoRequest Started...") if self.__DEBUG_IcmpHelperLibrary else 0

        # Reset statistics for this ping session
        IcmpHelperLibrary.IcmpPacket.resetPingStatistics()

        for i in range(4):
            # Build packet
            icmpPacket = IcmpHelperLibrary.IcmpPacket()

            randomIdentifier = (os.getpid() & 0xffff)      # Get as 16 bit number - Limit based on ICMP header standards
                                                           # Some PIDs are larger than 16 bit

            packetIdentifier = randomIdentifier
            packetSequenceNumber = i

            icmpPacket.buildPacket_echoRequest(packetIdentifier, packetSequenceNumber)  # Build ICMP for IP payload
            icmpPacket.setIcmpTarget(host)
            icmpPacket.sendEchoRequest()                                                # Build IP

            icmpPacket.printIcmpPacketHeader_hex() if self.__DEBUG_IcmpHelperLibrary else 0
            icmpPacket.printIcmpPacket_hex() if self.__DEBUG_IcmpHelperLibrary else 0
            # we should be confirming values are correct, such as identifier and sequence number and data

        # Print ping statistics summary
        IcmpHelperLibrary.IcmpPacket.printPingStatistics(host)

    def __sendIcmpTraceRoute(self, host):
        print("sendIcmpTraceRoute Started...") if self.__DEBUG_IcmpHelperLibrary else 0
        
        # Resolve destination IP
        try:
            destinationAddress = gethostbyname(host)
        except:
            print("Error: Unable to resolve host '%s'" % host)
            return
        
        print("\ntraceroute to %s (%s), 30 hops max" % (host, destinationAddress))
        
        maxHops = 30
        currentTtl = 1
        destinationReached = False
        
        while currentTtl <= maxHops and not destinationReached:
            # Build packet for this TTL
            icmpPacket = IcmpHelperLibrary.IcmpPacket()
            
            randomIdentifier = (os.getpid() & 0xffff)
            packetSequenceNumber = currentTtl - 1
            
            icmpPacket.buildPacket_echoRequest(randomIdentifier, packetSequenceNumber)
            icmpPacket.setIcmpTarget(host)
            icmpPacket.setTtl(currentTtl)
            
            # Send the traceroute probe for this TTL and check if destination reached
            destinationReached = self.__sendTraceRouteProbe(icmpPacket, currentTtl, randomIdentifier, 
                                                           packetSequenceNumber, destinationAddress)
            
            currentTtl += 1
        
        if destinationReached:
            print("\nTraceroute completed to destination %s" % destinationAddress)
        else:
            print("\nMaximum hop count reached. Destination unreachable or did not respond.")

    def __sendTraceRouteProbe(self, icmpPacket, ttl, expectedIdentifier, expectedSequenceNumber, destinationAddress):
        """Send a single traceroute probe and handle the response."""
        
        with socket(AF_INET, SOCK_RAW, IPPROTO_ICMP) as mySocket:
            mySocket.bind(("", 0))
            mySocket.setsockopt(IPPROTO_IP, IP_TTL, struct.pack('I', ttl))
            
            probeStartTime = time.time()
            mySocket.sendto(b''.join([icmpPacket._IcmpPacket__header, icmpPacket._IcmpPacket__data]), 
                           (destinationAddress, 0))
            
            readySockets, _, _ = select.select([mySocket], [], [], 2)
            
            if not readySockets:
                print("%d  *" % ttl)
                return False
            
            recvPacket, addr = mySocket.recvfrom(1024)
            probeEndTime = time.time()
            rttMs = (probeEndTime - probeStartTime) * 1000
            
            icmpType, icmpCode = recvPacket[20:22]
            icmpDescription = getIcmpCodeDescription(icmpType, icmpCode)
            
            if icmpType == 11:
                embeddedId, embeddedSeq = IcmpHelperLibrary.IcmpPacket.extractEmbeddedIcmpFields(recvPacket)
                if embeddedId == expectedIdentifier and embeddedSeq == expectedSequenceNumber:
                    print("TTL=%-2d  RTT=%-5d ms  Type=%-2d  Code=%d  (%s) %s" % (ttl, int(rttMs), icmpType, icmpCode, icmpDescription, addr[0]))
                else:
                    print("%d  *" % ttl)
            
            elif icmpType == 0:
                echoReplyId = struct.unpack("!H", recvPacket[24:26])[0]
                echoReplySeq = struct.unpack("!H", recvPacket[26:28])[0]
                if echoReplyId == expectedIdentifier and echoReplySeq == expectedSequenceNumber:
                    print("TTL=%-2d  RTT=%-5d ms  Type=%-2d  Code=%d  (%s) %s" % (ttl, int(rttMs), icmpType, icmpCode, "Destination reached", addr[0]))
                    return True
                else:
                    print("%d  *" % ttl)
            
            elif icmpType == 3:
                embeddedId, embeddedSeq = IcmpHelperLibrary.IcmpPacket.extractEmbeddedIcmpFields(recvPacket)
                if embeddedId == expectedIdentifier and embeddedSeq == expectedSequenceNumber:
                    print("TTL=%-2d  RTT=%-5d ms  Type=%-2d  Code=%d  (%s) %s" % (ttl, int(rttMs), icmpType, icmpCode, icmpDescription, addr[0]))
                    return True
                else:
                    print("%d  *" % ttl)
            
            else:
                print("%d  *" % ttl)
        
        return False


    def sendPing(self, targetHost):
        print("ping Started...") if self.__DEBUG_IcmpHelperLibrary else 0
        self.__sendIcmpEchoRequest(targetHost)

    def traceRoute(self, targetHost):
        print("traceRoute Started...") if self.__DEBUG_IcmpHelperLibrary else 0
        self.__sendIcmpTraceRoute(targetHost)


def main():
    icmpHelperPing = IcmpHelperLibrary()


    # Choose one of the following by uncommenting out the line
    #icmpHelperPing.sendPing("209.233.126.254")
  
    #icmpHelperPing.sendPing("www.google.com")

    #icmpHelperPing.sendPing("gaia.cs.umass.edu")

    
    icmpHelperPing.traceRoute("164.151.129.20")
    #icmpHelperPing.sendPing("164.151.129.20")
    #icmpHelperPing.traceRoute("122.56.99.243")
    #icmpHelperPing.traceRoute("200.10.227.250")  
    

    



if __name__ == "__main__":
    main()
