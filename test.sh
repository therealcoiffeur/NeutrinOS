 unset HISTFILE
 set +o history
 export HISTSIZE=0
 export HISTFILESIZE=0

 export DYLD_INSERT_LIBRARIES="$PWD/muon.dylib"
 exec /System/Volumes/Preboot/Cryptexes/App/System/Applications/Safari.app/Contents/MacOS/SafariForWebKitDevelopment
