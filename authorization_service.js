const soap = require('soap')
const http = require('http') // Fixed typo: requiere -> require
const fs = require('fs')     // Fixed typo: requiere -> require

// 1. Define the service logic that matches the WSDL operations
const isoService = {
    IsoAuthService: {
        IsoAuthPort: {
            authorizationPing: function(args) {
                const header = "0158"; // size of message (fixed typo: cosnt -> const)

                // MTI (Message Type Indicator)
                const versionIso = 0;      // ISO 8583 implementation: 1987 (fixed typo: cosnt -> const)
                const messageClass = 1;    // Authorization services
                const messageFunction = 0; // Request (usually 0 for request, 4 for other notifications) (fixed typo: cosnt -> const)
                const messageOrigin = 0;   // Acquirer

                // Primary Bitmap (64 bits)
                // 1 = Field is PRESENT in the message data, 0 = Field is ABSENT
                const primaryBitmap = {
                    bit_01: 0, // Secondary bitmap indicator (0 = Not present)
                    bit_02: 0, // Primary Account Number (PAN)
                    bit_03: 0, // Processing Code
                    bit_04: 0, // Amount, transaction
                    bit_05: 0, // Amount, settlement
                    bit_06: 0, // Amount, cardholder billing
                    bit_07: 1, // Transmission date & time (REQUIRED for Ping/Echo)
                    bit_08: 0, // Amount, cardholder billing fee
                    bit_09: 0, // Conversion rate, settlement
                    bit_10: 0, // Conversion rate, cardholder billing
                    bit_11: 1, // Systems Trace Audit Number - STAN (REQUIRED for tracing)
                    bit_12: 0, // Time, local transaction
                    bit_13: 0, // Date, local transaction
                    bit_14: 0, // Date, expiration
                    bit_15: 0, // Date, settlement
                    bit_16: 0, // Date, conversion
                    bit_17: 0, // Date, capture
                    bit_18: 0, // Merchant type / MCC
                    bit_19: 0, // Acquiring institution country code
                    bit_20: 0, // PAN extended, country code
                    bit_21: 0, // Forwarding institution country code
                    bit_22: 0, // Point of service entry mode
                    bit_23: 0, // Card sequence number
                    bit_24: 0, // Network International Identifier (NII)
                    bit_25: 0, // Point of service condition code
                    bit_26: 0, // Point of service capture code
                    bit_27: 0, // Authorizing identification response length
                    bit_28: 0, // Amount, transaction fee
                    bit_29: 0, // Amount, settlement fee
                    bit_30: 0, // Amount, transaction processing fee
                    bit_31: 0, // Amount, settlement processing fee
                    bit_32: 0, // Acquiring institution identification code
                    bit_33: 0, // Forwarding institution identification code
                    bit_34: 0, // Primary account number, extended
                    bit_35: 0, // Track 2 data
                    bit_36: 0, // Track 3 data
                    bit_37: 0, // Retrieval reference number (RRN)
                    bit_38: 0, // Authorization identification response
                    bit_39: 0, // Response code
                    bit_40: 0, // Service restriction code
                    bit_41: 0, // Card acceptor terminal identification (TID)
                    bit_42: 0, // Card acceptor identification code (MID)
                    bit_43: 0, // Card acceptor name/location
                    bit_44: 0, // Additional response data
                    bit_45: 0, // Track 1 data
                    bit_46: 0, // Additional data - ISO
                    bit_47: 0, // Additional data - National
                    bit_48: 1, // Additional data - Private (OPTIONAL: Used here to store Ping Type, e.g., 'ECHO')
                    bit_49: 0, // Currency code, transaction
                    bit_50: 0, // Currency code, settlement
                    bit_51: 0, // Currency code, cardholder billing
                    bit_52: 0, // Personal identification number (PIN) data
                    bit_53: 0, // Security related control information
                    bit_54: 0, // Additional amounts
                    bit_55: 0, // Integrated circuit card (ICC) / EMV data
                    bit_56: 0, // Reserved ISO
                    bit_57: 0, // Reserved National
                    bit_58: 0, // Reserved Private
                    bit_59: 0, // National geographic data
                    bit_60: 0, // Reserved Private
                    bit_61: 0, // Reserved Private
                    bit_62: 0, // Reserved Private
                    bit_63: 0, // Reserved Private
                    bit_64: 0  // Message Authentication Code (MAC)
                };

                // Example of creating the data fields payload based on the bitmap above
                const transmissionDateTime = "0614134100"; // MMDDhhmmss (June 14, 13:41:00)
                const stan = "000001";                   // 6-digit unique number
                const privateData = "PING-TEST";          // Custom data payload for Bit 48

                // Next step would be converting primaryBitmap object into 16 Hex characters...
                // --- Parrsing to hex ---
                function toHex(bitmapObj) {
                    try {
                        let binaryString = "";
                        
                        // Loop through all 64 bits in correct order (bit_01 to bit_64)
                        for (let i = 1; i <= 64; i++) {
                            // Pad bit number with zero to match key format: bit_01, bit_02...
                            const bitKey = `bit_${String(i).padStart(2, '0')}`;
                            binaryString += bitmapObj[bitKey] ? "1" : "0";
                        }

                        // Convert 64-bit binary string to 16 Hex characters (4 bits per hex digit)
                        let hexResult = "";
                        for (let i = 0; i < binaryString.length; i += 4) {
                            const fourBits = binaryString.substring(i, i + 4);
                            hexResult += parseInt(fourBits, 2).toString(16).toUpperCase();
                        }

                        return hexResult;
                    } catch (e) {
                        console.error(`Error in toHex: ${e.message}`);
                        return null;
                    }
                }

                // --- 2. FUNKCE PRO SLOUČENÍ (MERGE) ISO ZPRÁVY ---
                function mergeIsoMessage(mti, bitmapHex, dataFields) {
                    const messagePayload = `${mti}${bitmapHex}${dataFields}`;
                    const calculatedHeader = String(messagePayload.length).padStart(4, '0');
                    
                    return `${calculatedHeader}${messagePayload}`;
                }

               //Building bitmap
                
                const mtiString = `${versionIso}${messageClass}${messageFunction}${messageOrigin}`; // Construct MTI string from individual numerical digits
                const hexBitmap = toHex(primaryBitmap);  // Parse object to 16 Hex characters
                const formattedField48 = String(privateData.length).padStart(2, '0') + privateData; 
                const actualDataPayload = `${transmissionDateTime}${stan}${formattedField48}`;  // Concatenate actual data elements strictly in ascending order (Field 7 + Field 11 + Field 48)
                const finalIsoMessage = mergeIsoMessage(mtiString, hexBitmap, actualDataPayload);  // Merge everything into the final string

                // Print results to your nodemon console for debugging
                console.log("=== ISO 8583 BUILDER OUTPUT ===");
                console.log(`MTI:    ${mtiString}`);
                console.log(`Bitmap: ${hexBitmap} (Should be: 0220000000000080)`);
                console.log(`Data:   ${actualDataPayload}`);
                console.log(`Final:  ${finalIsoMessage}`);
                console.log("===============================");

                // Return final message to the SOAP response buffer
                return { responseIso: finalIsoMessage };
            } 
        } 
    } 
}; 
