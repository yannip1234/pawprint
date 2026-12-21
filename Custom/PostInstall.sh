#!/bin/sh
# Configure Columbia University PawPrint queues with 1200 DPI (Best) and 2-Sided (Duplex) enabled

PPD_DIR="/Library/Printers/PPDs/Contents/Resources"
GENERIC_PPD="/System/Library/Frameworks/ApplicationServices.framework/Versions/A/Frameworks/PrintCore.framework/Versions/A/Resources/Generic.ppd"

BW_PPD="$PPD_DIR/PawPrint.ppd"
COLOR_PPD="$PPD_DIR/PawPrint-Color.ppd"
[ -f "$BW_PPD" ] || BW_PPD="$GENERIC_PPD"
[ -f "$COLOR_PPD" ] || COLOR_PPD="$GENERIC_PPD"

/usr/sbin/lpadmin \
    -p PawPrint-Color-Printing \
    -v popup://pawprtprodprt03.adcu.columbia.edu/PawPrint-Color-Popup \
    -o printer-is-shared=false \
    -o ColorModel=CMYK \
    -o Resolution=1200dpi \
    -o APOptionalDuplexer=True \
    -o Duplex=DuplexNoTumble \
    -E \
    -P "$COLOR_PPD"

/usr/sbin/lpadmin \
    -p PawPrint-Printing \
    -v popup://pawprtprodprt03.adcu.columbia.edu/PawPrint-Popup \
    -o printer-is-shared=false \
    -o Resolution=1200dpi \
    -o APOptionalDuplexer=True \
    -o Duplex=DuplexNoTumble \
    -E \
    -P "$BW_PPD"
