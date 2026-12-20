#!/bin/bash
# Sourced by stage_scene.sh on its unique, verified, disposable image.
# This is a display adapter for the emulator. Never package it for the car.

stage_software_video() {
    local mode=$1 video_dir=/opt/gr86-emulator/video unit_dir=/etc/systemd/system
    local dropin=/etc/systemd/system/carplay.service.d config=/etc/pfcfg/carplay.cfg
    local folder file
    [[ "$mode" == software || "$mode" == check || "$mode" == observe || "$mode" == surface ]]
    python3 -B tools/graphics/stage_receiver_video.py --output-dir "$out/video"
    (cd "$out/video" && sha256sum -c --strict --status "$OLDPWD/tmp/graphics-deps/video-software/video-libraries.local.sha256")
    debugfs -R "dump $config $out/original-video.cfg" "$image" >> "$log" 2>&1
    debugfs -R "dump /lib/systemd/system/carplay.service $out/carplay.service" "$image" >> "$log" 2>&1
    debugfs -R "dump /lib/systemd/system/carplay_ps.service $out/carplay_ps.service" "$image" >> "$log" 2>&1
    sha256sum -c --strict --status - <<EOF
043cfd6ca1f3be0abfc6b83d03a4fbacb3b6d2eb95ed4aa24d6aad9d83a19729  $out/original-video.cfg
aa4acf5a2fa3a9ad8089d7a8fdfa09b0b6c844274b8360f09f21de709635d2dc  $out/carplay.service
105a0034bf77270e839234dd044e0f6666e0a26d835a9a57124872450721600c  $out/carplay_ps.service
EOF
    python3 -B tools/graphics/prepare_software_config.py "$out/original-video.cfg" "$out/expected-video.cfg"
    cmp "$out/expected-video.cfg" "$out/video/carplay-software.cfg"
    for folder in "$video_dir" "$video_dir/video-libs" "$video_dir/video-plugins" "$dropin"; do
        if debugfs -R "stat $folder" "$image" 2>/dev/null | grep -q '^Inode:'; then return 2; fi
        debugfs -w -R "mkdir $folder" "$image" >> "$log" 2>&1
    done
    while read -r digest file; do
        [[ "$digest" =~ ^[0-9a-f]{64}$ && "$file" =~ ^video-(libs|plugins)/lib[a-z0-9.]+$ ]]
        put_new "$out/video/$file" "$video_dir/$file" 0755
    done < "tmp/graphics-deps/video-software/video-libraries.local.sha256"
    debugfs -w -R "rm $config" "$image" >> "$log" 2>&1
    put_new "$out/video/carplay-software.cfg" "$config" 0755

    # Keep the same receiver, prerequisite units, readiness, input adapter
    # and registry policy. Only this service gets the software decoder.
    cat > "$out/video-environment.conf" <<EOF
[Service]
Environment=XDG_RUNTIME_DIR=/tmp
Environment=WAYLAND_DISPLAY=wayland-0
Environment=GST_PLUGIN_PATH=$video_dir/video-plugins
Environment=GST_PLUGIN_SYSTEM_PATH=/usr/lib64/gstreamer-1.0
Environment=LD_LIBRARY_PATH=$video_dir/video-libs:/usr/lib/gstreamer-1.0
EOF
    put_new "$out/video-environment.conf" "$dropin/20-gr86-software-video.conf"
    if [[ "$mode" == observe || "$mode" == surface ]]; then
        sh "$src/plane/build_video_observer.sh" "$out"
        put_new "$out/gr86-video-observer" "$video_dir/observer" 0755
        sh -n "$src/observe/video-observe.sh"
        put_new "$src/observe/video-observe.sh" "$video_dir/observe.sh" 0755
        if [[ "$mode" == surface ]]; then
            local clip=tmp/graphics-deps/video-software/synthetic-display.264
            echo "f36ffc4b08ddf90c07a4310fe13d57de7fd97ef59077faa4131404e193294219  $clip" | sha256sum -c --strict --status -
            put_new "$clip" "$video_dir/surface.264"
        fi
        {
            echo '[Unit]'
            echo 'Description=GR86 isolated IVI surface observer'
            echo 'DefaultDependencies=no'
            echo 'After=carplay.service carplay_ps.service weston.service'
            cat "$out/video-environment.conf"
            echo 'Type=simple'
            echo 'Environment=GST_REGISTRY_1_0=/run/gr86-video-observe.bin'
            echo "ExecStart=/bin/sh $video_dir/observe.sh $mode"
        } > "$out/gr86-video-observe.service"
        put_new "$out/gr86-video-observe.service" "$unit_dir/gr86-video-observe.service"
        local want=$unit_dir/multi-user.target.wants/gr86-video-observe.service
        debugfs -w -R "symlink $want ../gr86-video-observe.service" "$image" >> "$log" 2>&1
        debugfs -R "stat $want" "$image" 2>/dev/null | grep -q 'Type: symlink'
    elif [[ "$mode" == check ]]; then
        # Opt-in, finite codec test. No fake attach or projection state.
        echo '020c2833475a5c990ba5b65ff72b315742bff3f9bb6241b568b16489b074068e  tools/graphics/synthetic.264' | sha256sum -c --strict --status -
        put_new tools/graphics/synthetic.264 "$video_dir/control.264"
        sh -n "$src/observe/video-check.sh"
        put_new "$src/observe/video-check.sh" "$video_dir/check.sh" 0755
        {
            echo '[Unit]'
            echo 'Description=Isolated GR86 decoder check'
            echo 'DefaultDependencies=no'
            echo 'After=carplay.service carplay_ps.service weston.service'
            cat "$out/video-environment.conf"
            echo 'Type=simple'
            echo 'Environment=GST_REGISTRY_1_0=/run/gr86-video-check.bin'
            echo 'ExecStart=/bin/sh /opt/gr86-emulator/video/check.sh'
        } > "$out/gr86-video-check.service"
        put_new "$out/gr86-video-check.service" "$unit_dir/gr86-video-check.service"
        local want=$unit_dir/multi-user.target.wants/gr86-video-check.service
        debugfs -w -R "symlink $want ../gr86-video-check.service" "$image" >> "$log" 2>&1
        debugfs -R "stat $want" "$image" 2>/dev/null | grep -q 'Type: symlink'
    fi
}
