"use client";

/**
 * SpaceBackground — the orbital EVA scene that sits behind the app shell.
 *
 * Physically-motivated lighting: in LEO the only meaningful sources are the Sun
 * and Earth's albedo (Earth fills ~half the sky, so it acts as a broad blue
 * light from below, not a point light). There is no atmospheric scattering and
 * no camera fill, so contrast is extreme — that is what makes it read as real.
 *
 * Assets are served from /public (earth textures from three.js's NASA Blue
 * Marble set, astronaut suit from a rigged PBR GLB with baked animations).
 *
 * Performance: skipped entirely on narrow viewports and when the user asks for
 * reduced motion (a single still frame is rendered instead).
 */

import { useEffect, useRef, useState } from "react";

import { SPACE_BG_EVENT, SPACE_BG_STORAGE_KEY, spaceBgEnabled } from "@/components/fx/space-bg-toggle";

/**
 * Opt-in gate for the orbital EVA scene. Nothing is rendered and nothing is
 * fetched (no canvas, no 16MB model, no textures, no render loop) unless the
 * user has switched it on — see SpaceBgToggle.
 */
export function SpaceBackground() {
  const [enabled, setEnabled] = useState(false);

  useEffect(() => {
    setEnabled(spaceBgEnabled());
    const onToggle = (e: Event) => setEnabled(Boolean((e as CustomEvent<boolean>).detail));
    const onStorage = (e: StorageEvent) => {
      if (e.key === SPACE_BG_STORAGE_KEY) setEnabled(e.newValue === "on");
    };
    window.addEventListener(SPACE_BG_EVENT, onToggle);
    window.addEventListener("storage", onStorage);
    return () => {
      window.removeEventListener(SPACE_BG_EVENT, onToggle);
      window.removeEventListener("storage", onStorage);
    };
  }, []);

  if (!enabled) return null;
  return <SpaceScene />;
}

function SpaceScene() {
  const hostRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const host = hostRef.current;
    if (!host) return;
    if (typeof window === "undefined") return;

    const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    // Narrow screens get no 3D background: the scene is heavy and unreadable there.
    if (window.innerWidth < 1024) return;

    let disposed = false;
    let raf = 0;
    let cleanup: (() => void) | undefined;

    (async () => {
      const THREE = await import("three");
      const { OrbitControls } = await import("three/examples/jsm/controls/OrbitControls.js");
      const { GLTFLoader } = await import("three/examples/jsm/loaders/GLTFLoader.js");
      const { EffectComposer } = await import("three/examples/jsm/postprocessing/EffectComposer.js");
      const { RenderPass } = await import("three/examples/jsm/postprocessing/RenderPass.js");
      const { GTAOPass } = await import("three/examples/jsm/postprocessing/GTAOPass.js");
      const { UnrealBloomPass } = await import("three/examples/jsm/postprocessing/UnrealBloomPass.js");
      const { OutputPass } = await import("three/examples/jsm/postprocessing/OutputPass.js");
      if (disposed) return;

      const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: false, powerPreference: "high-performance" });
      renderer.setPixelRatio(Math.min(window.devicePixelRatio, 1.5));
      renderer.setSize(host.clientWidth, host.clientHeight);
      renderer.toneMapping = THREE.ACESFilmicToneMapping;
      renderer.toneMappingExposure = 0.92;
      renderer.shadowMap.enabled = true;
      renderer.shadowMap.type = THREE.PCFSoftShadowMap;
      renderer.domElement.style.display = "block";
      host.appendChild(renderer.domElement);

      const scene = new THREE.Scene();
      scene.background = new THREE.Color(0x010106);

      const camera = new THREE.PerspectiveCamera(46, host.clientWidth / host.clientHeight, 0.1, 900);
      camera.position.set(2.0, 2.0, 12.2);

      const controls = new OrbitControls(camera, renderer.domElement);
      controls.target.set(1.75, 1.0, 0);
      controls.enableDamping = true;
      controls.dampingFactor = 0.085;
      controls.enablePan = false;
      controls.enableZoom = true;
      controls.minDistance = 7.5;
      controls.maxDistance = 17;
      controls.zoomSpeed = 0.6;
      controls.rotateSpeed = 0.5;
      controls.minPolarAngle = Math.PI * 0.18;
      controls.maxPolarAngle = Math.PI * 0.72;
      let userDragged = false;
      controls.addEventListener("start", () => {
        userDragged = true;
      });

      // ---------- sun: the only real light source ----------
      const sunDir = new THREE.Vector3(-16, 9, -4).normalize();

      const texLoader = new THREE.TextureLoader();
      const srgb = (t: import("three").Texture) => {
        t.colorSpace = THREE.SRGBColorSpace;
        return t;
      };

      // ---------- Earth ----------
      const earthGroup = new THREE.Group();
      earthGroup.rotation.z = 0.32;
      earthGroup.rotation.y = 1.9;
      earthGroup.position.set(-6, -30.5, -16);
      scene.add(earthGroup);

      const earthRadius = 26;
      const earthMat = new THREE.MeshPhongMaterial({
        map: srgb(texLoader.load("/textures/earth_atmos_2048.jpg")),
        bumpMap: texLoader.load("/textures/earth_normal_2048.jpg"),
        bumpScale: 0.62,
        specularMap: texLoader.load("/textures/earth_specular_2048.jpg"),
        specular: new THREE.Color(0x2c4a63),
        shininess: 16,
        emissiveMap: srgb(texLoader.load("/textures/earth_lights_2048.png")),
        emissive: new THREE.Color(0xffffff),
        emissiveIntensity: 5.5,
      });
      // City lights only on the night side (sun-angle mask injected into the shader).
      const earthSun = { value: sunDir.clone() };
      earthMat.onBeforeCompile = (sh) => {
        sh.uniforms.uSunDir = earthSun;
        sh.vertexShader = "varying vec3 vWN;\n" + sh.vertexShader.replace(
          "#include <begin_vertex>",
          "#include <begin_vertex>\n  vWN = normalize(mat3(modelMatrix) * objectNormal);",
        );
        sh.fragmentShader = "varying vec3 vWN;\nuniform vec3 uSunDir;\n" + sh.fragmentShader.replace(
          "#include <emissivemap_fragment>",
          `#include <emissivemap_fragment>
     float ndlE = dot(normalize(vWN), normalize(uSunDir));
     totalEmissiveRadiance *= smoothstep(0.16, -0.18, ndlE);`,
        );
      };
      const earth = new THREE.Mesh(new THREE.SphereGeometry(earthRadius, 96, 64), earthMat);
      earthGroup.add(earth);

      const clouds = new THREE.Mesh(
        new THREE.SphereGeometry(earthRadius * 1.008, 96, 64),
        new THREE.MeshPhongMaterial({
          map: srgb(texLoader.load("/textures/earth_clouds_1024.png")),
          transparent: true,
          opacity: 0.74,
          depthWrite: false,
          specular: new THREE.Color(0x111111),
          shininess: 4,
        }),
      );
      earthGroup.add(clouds);

      const atmoUniforms = { uSunDir: { value: sunDir.clone() }, uCamPos: { value: camera.position } };
      earthGroup.add(
        new THREE.Mesh(
          new THREE.SphereGeometry(earthRadius * 1.045, 96, 64),
          new THREE.ShaderMaterial({
            uniforms: atmoUniforms,
            vertexShader: `
              varying vec3 vWN; varying vec3 vWP;
              void main(){
                vWN = normalize(mat3(modelMatrix) * normal);
                vec4 wp = modelMatrix * vec4(position, 1.0);
                vWP = wp.xyz;
                gl_Position = projectionMatrix * viewMatrix * wp;
              }`,
            fragmentShader: `
              uniform vec3 uSunDir; uniform vec3 uCamPos;
              varying vec3 vWN; varying vec3 vWP;
              void main(){
                vec3 V = normalize(uCamPos - vWP);
                float fres = pow(1.0 - abs(dot(V, normalize(vWN))), 3.0);
                float lit = clamp(dot(normalize(vWN), normalize(uSunDir)), 0.0, 1.0);
                float scatter = pow(lit, 0.75);
                vec3 deep = vec3(0.06, 0.19, 0.62);
                vec3 bright = vec3(0.45, 0.78, 1.0);
                vec3 col = mix(deep, bright, scatter);
                float a = fres * (0.03 + scatter * 1.20);
                gl_FragColor = vec4(col * (0.5 + scatter * 1.5), a);
              }`,
            blending: THREE.AdditiveBlending,
            side: THREE.BackSide,
            transparent: true,
            depthWrite: false,
          }),
        ),
      );

      // ---------- stars ----------
      const starTex = (() => {
        const cv = document.createElement("canvas");
        cv.width = cv.height = 64;
        const cx = cv.getContext("2d")!;
        const g = cx.createRadialGradient(32, 32, 0, 32, 32, 32);
        g.addColorStop(0, "rgba(255,255,255,1)");
        g.addColorStop(0.3, "rgba(255,255,255,0.72)");
        g.addColorStop(0.62, "rgba(255,255,255,0.16)");
        g.addColorStop(1, "rgba(255,255,255,0)");
        cx.fillStyle = g;
        cx.beginPath();
        cx.arc(32, 32, 32, 0, Math.PI * 2);
        cx.fill();
        const t = new THREE.CanvasTexture(cv);
        t.colorSpace = THREE.SRGBColorSpace;
        return t;
      })();
      const starShell = (count: number, rMin: number, rMax: number, size: number, opacity: number) => {
        const pos = new Float32Array(count * 3);
        const col = new Float32Array(count * 3);
        const c = new THREE.Color();
        for (let i = 0; i < count; i++) {
          const v = new THREE.Vector3().randomDirection().multiplyScalar(rMin + Math.random() * (rMax - rMin));
          pos.set([v.x, v.y, v.z], i * 3);
          const k = Math.random();
          if (k < 0.15) c.setHSL(0.58, 0.5, 0.88);
          else if (k < 0.28) c.setHSL(0.1, 0.45, 0.86);
          else c.setHSL(0.6, 0.04, 0.94 - Math.random() * 0.3);
          col.set([c.r, c.g, c.b], i * 3);
        }
        const g = new THREE.BufferGeometry();
        g.setAttribute("position", new THREE.BufferAttribute(pos, 3));
        g.setAttribute("color", new THREE.BufferAttribute(col, 3));
        scene.add(
          new THREE.Points(
            g,
            new THREE.PointsMaterial({
              size,
              map: starTex,
              vertexColors: true,
              transparent: true,
              opacity,
              alphaTest: 0.02,
              sizeAttenuation: true,
              depthWrite: false,
              fog: false,
              blending: THREE.AdditiveBlending,
            }),
          ),
        );
      };
      starShell(2400, 260, 420, 1.15, 0.62);
      starShell(1200, 200, 320, 1.7, 0.44);
      starShell(420, 180, 260, 2.5, 0.28);

      // ---------- lights: one sun + earthshine, nothing else ----------
      const sunLight = new THREE.DirectionalLight(0xfff6e8, 4.6);
      sunLight.position.copy(sunDir).multiplyScalar(60);
      sunLight.castShadow = true;
      sunLight.shadow.mapSize.set(1024, 1024);
      sunLight.shadow.camera.near = 30;
      sunLight.shadow.camera.far = 110;
      sunLight.shadow.camera.left = -6;
      sunLight.shadow.camera.right = 6;
      sunLight.shadow.camera.top = 6;
      sunLight.shadow.camera.bottom = -6;
      sunLight.shadow.bias = -0.0009;
      sunLight.shadow.normalBias = 0.02;
      scene.add(sunLight, sunLight.target);

      const earthShine = new THREE.DirectionalLight(0x4a7fc0, 2.2);
      earthShine.position.set(-2, -10, 3.5);
      scene.add(earthShine);
      scene.add(new THREE.AmbientLight(0x0a1220, 0.3));

      // ---------- environment for the suit's reflections ----------
      {
        const pmrem = new THREE.PMREMGenerator(renderer);
        const envScene = new THREE.Scene();
        envScene.background = new THREE.Color(0x050810);
        envScene.add(
          new THREE.Mesh(
            new THREE.SphereGeometry(50, 32, 16),
            new THREE.MeshBasicMaterial({ color: 0x0a1428, side: THREE.BackSide }),
          ),
        );
        const sunBall = new THREE.Mesh(
          new THREE.SphereGeometry(6, 16, 12),
          new THREE.MeshBasicMaterial({ color: 0xfff6e0 }),
        );
        sunBall.position.copy(sunDir).multiplyScalar(38);
        envScene.add(sunBall);
        const earthBall = new THREE.Mesh(
          new THREE.SphereGeometry(22, 24, 16),
          new THREE.MeshBasicMaterial({ color: 0x2b5f9e }),
        );
        earthBall.position.set(-6, -28, -14);
        envScene.add(earthBall);
        scene.environment = pmrem.fromScene(envScene, 0.06).texture;
      }

      // ---------- ISS: truss + four solar wings ----------
      const panelMat = new THREE.MeshStandardMaterial({ color: 0x1a2b52, metalness: 0.82, roughness: 0.28, emissive: 0x0a1730, emissiveIntensity: 0.45 });
      const cellLineMat = new THREE.MeshStandardMaterial({ color: 0x35538f, metalness: 0.7, roughness: 0.35, emissive: 0x1b3560, emissiveIntensity: 0.8 });
      const trussMat = new THREE.MeshStandardMaterial({ color: 0xc2c8d0, metalness: 0.94, roughness: 0.36 });
      const solarWing = (len: number, wid: number, strips: number) => {
        const g = new THREE.Group();
        const sw = wid / strips;
        for (let i = 0; i < strips; i++) {
          const strip = new THREE.Mesh(new THREE.BoxGeometry(sw * 0.92, len, 0.03), panelMat);
          strip.position.x = -wid / 2 + sw * (i + 0.5);
          g.add(strip);
        }
        for (let j = 0; j < 6; j++) {
          const line = new THREE.Mesh(new THREE.BoxGeometry(wid, 0.022, 0.035), cellLineMat);
          line.position.y = -len / 2 + (len / 6) * (j + 0.5);
          g.add(line);
        }
        for (const sx of [-1, 1]) {
          const rail = new THREE.Mesh(new THREE.BoxGeometry(0.05, len, 0.06), trussMat);
          rail.position.x = (sx * wid) / 2;
          g.add(rail);
        }
        const base = new THREE.Mesh(new THREE.BoxGeometry(wid, 0.06, 0.06), trussMat);
        base.position.y = -len / 2;
        g.add(base);
        return g;
      };
      const station = new THREE.Group();
      station.position.set(13.2, 8.0, -14.5);
      station.rotation.set(0.18, -0.55, 0.1);
      station.scale.setScalar(0.66);
      scene.add(station);
      {
        station.add(new THREE.Mesh(new THREE.BoxGeometry(13, 0.3, 0.3), trussMat));
        for (let i = 0; i < 11; i++) {
          const rib = new THREE.Mesh(new THREE.TorusGeometry(0.21, 0.03, 8, 14), trussMat);
          rib.rotation.y = Math.PI / 2;
          rib.position.x = -6 + i * 1.2;
          station.add(rib);
        }
        for (const sx of [-1, 1]) {
          const up = solarWing(9.5, 3.4, 9);
          up.position.set(sx * 3.6, 4.75, 0);
          station.add(up);
          const down = solarWing(9.5, 3.4, 9);
          down.position.set(sx * 3.6, -4.75, 0);
          down.rotation.z = Math.PI;
          station.add(down);
        }
        const modMat = new THREE.MeshStandardMaterial({ color: 0xd9d3c5, metalness: 0.45, roughness: 0.6 });
        const mod = new THREE.Mesh(new THREE.CylinderGeometry(0.62, 0.62, 3.4, 22), modMat);
        mod.rotation.z = Math.PI / 2;
        mod.position.set(-0.4, -0.85, 0);
        station.add(mod);
        const rad = new THREE.Mesh(
          new THREE.BoxGeometry(1.9, 1.15, 0.05),
          new THREE.MeshStandardMaterial({ color: 0xe4e0d6, metalness: 0.4, roughness: 0.62, side: THREE.DoubleSide }),
        );
        rad.position.set(-2.6, -1.6, 0.35);
        station.add(rad);
      }

      // ---------- tether ----------
      {
        const a = new THREE.Vector3(10.4, 6.2, -10.2);
        const b = new THREE.Vector3(6.65, 1.5, 0.9);
        const mid = a.clone().lerp(b, 0.5).add(new THREE.Vector3(0, -2.0, 0.9));
        const curve = new THREE.CatmullRomCurve3([a, mid, b]);
        scene.add(
          new THREE.Mesh(
            new THREE.TubeGeometry(curve, 90, 0.035, 8),
            new THREE.MeshStandardMaterial({ color: 0xb08a3e, metalness: 0.5, roughness: 0.5 }),
          ),
        );
      }

      // ---------- astronaut ----------
      const astroG = new THREE.Group();
      astroG.position.set(7.0, 1.0, 1.4);
      scene.add(astroG);
      let mixer: import("three").AnimationMixer | null = null;

      new GLTFLoader().load(
        "/models/astronaut.glb",
        (gltf) => {
          if (disposed) return;
          const model = gltf.scene;
          model.traverse((o) => {
            const mesh = o as import("three").Mesh;
            if (mesh.isMesh) {
              mesh.castShadow = true;
              mesh.receiveShadow = true;
              mesh.frustumCulled = false;
              const mats = Array.isArray(mesh.material) ? mesh.material : [mesh.material];
              for (const m of mats) {
                const std = m as import("three").MeshStandardMaterial;
                if (!std) continue;
                std.envMapIntensity = 1.15;
                std.aoMapIntensity = 0.85;
                std.needsUpdate = true;
              }
            }
          });
          astroG.add(model);

          // Skinned bounds are the truth for rigged models (geometry bboxes lie).
          model.updateMatrixWorld(true);
          const measure = () => {
            let minY = Infinity, maxY = -Infinity, minX = Infinity, maxX = -Infinity, minZ = Infinity, maxZ = -Infinity;
            model.traverse((o) => {
              const sm = o as import("three").SkinnedMesh;
              if (sm.isSkinnedMesh && sm.computeBoundingBox) {
                sm.computeBoundingBox();
                const bb = sm.boundingBox!.clone().applyMatrix4(sm.matrixWorld);
                minY = Math.min(minY, bb.min.y); maxY = Math.max(maxY, bb.max.y);
                minX = Math.min(minX, bb.min.x); maxX = Math.max(maxX, bb.max.x);
                minZ = Math.min(minZ, bb.min.z); maxZ = Math.max(maxZ, bb.max.z);
              }
            });
            return { minY, maxY, minX, maxX, minZ, maxZ };
          };
          const TARGET_H = 3.85;
          let bb = measure();
          if (Number.isFinite(bb.maxY - bb.minY) && bb.maxY - bb.minY > 0.01) {
            model.scale.multiplyScalar(TARGET_H / (bb.maxY - bb.minY));
            model.updateMatrixWorld(true);
            bb = measure();
            const center = new THREE.Vector3((bb.minX + bb.maxX) / 2, (bb.minY + bb.maxY) / 2, (bb.minZ + bb.maxZ) / 2);
            astroG.worldToLocal(center);
            model.position.add(new THREE.Vector3(0, 0.15, 0).sub(center));
          }

          if (gltf.animations?.length) {
            mixer = new THREE.AnimationMixer(model);
            const clip = gltf.animations.find((a) => /floating|idle|float/i.test(a.name)) ?? gltf.animations[0];
            const action = mixer.clipAction(clip);
            action.setLoop(THREE.LoopRepeat, Infinity);
            action.play();
            if (reduceMotion) mixer.update(0.5);
          }
        },
        undefined,
        () => {
          /* model missing: the scene still renders without him */
        },
      );

      // ---------- post ----------
      const composer = new EffectComposer(renderer);
      composer.addPass(new RenderPass(scene, camera));
      const gtao = new GTAOPass(scene, camera, host.clientWidth, host.clientHeight);
      gtao.output = GTAOPass.OUTPUT.Default;
      gtao.updateGtaoMaterial({ radius: 0.3, distanceExponent: 1.6, thickness: 1.6, scale: 1.0, samples: 16, distanceFallOff: 1.0 });
      composer.addPass(gtao);
      composer.addPass(new UnrealBloomPass(new THREE.Vector2(host.clientWidth, host.clientHeight), 0.26, 0.55, 0.86));
      composer.addPass(new OutputPass());

      // ---------- interaction ----------
      const pointer = new THREE.Vector2(0, 0);
      const onPointerMove = (e: PointerEvent) => {
        pointer.x = (e.clientX / window.innerWidth) * 2 - 1;
        pointer.y = -(e.clientY / window.innerHeight) * 2 + 1;
      };
      window.addEventListener("pointermove", onPointerMove, { passive: true });

      const resize = () => {
        const w = host.clientWidth;
        const h = host.clientHeight;
        if (!w || !h) return;
        camera.aspect = w / h;
        camera.updateProjectionMatrix();
        renderer.setSize(w, h);
        composer.setSize(w, h);
        gtao.setSize(w, h);
      };
      window.addEventListener("resize", resize);
      const ro = new ResizeObserver(resize);
      ro.observe(host);

      const clock = new THREE.Clock();
      const astroBase = { x: 7.0, y: 1.0, z: 1.4 };
      const tick = () => {
        raf = requestAnimationFrame(tick);
        const t = clock.getElapsedTime();

        earth.rotation.y = t * 0.0062;
        clouds.rotation.y = t * 0.0079;
        atmoUniforms.uCamPos.value.copy(camera.position);

        astroG.position.set(
          astroBase.x + Math.sin(t * 0.23) * 0.16 + Math.sin(t * 0.71) * 0.03,
          astroBase.y + Math.sin(t * 0.37) * 0.17 + Math.sin(t * 0.93) * 0.02,
          astroBase.z + Math.cos(t * 0.19) * 0.12,
        );
        astroG.rotation.set(
          0.2 + Math.sin(t * 0.29) * 0.055,
          -0.69 + Math.sin(t * 0.17) * 0.1 + pointer.x * 0.26,
          -0.22 + Math.sin(t * 0.21) * 0.05,
        );
        if (mixer) mixer.update(1 / 60);

        if (!userDragged) {
          controls.target.x += (1.75 + pointer.x * 0.85 - controls.target.x) * 0.075;
          controls.target.y += (1.0 + pointer.y * 0.45 - controls.target.y) * 0.075;
        }
        controls.update();
        composer.render();
      };

      if (reduceMotion) {
        composer.render(); // one still frame
      } else {
        tick();
      }

      cleanup = () => {
        cancelAnimationFrame(raf);
        window.removeEventListener("pointermove", onPointerMove);
        window.removeEventListener("resize", resize);
        ro.disconnect();
        controls.dispose();
        composer.dispose();
        renderer.dispose();
        renderer.domElement.remove();
        scene.traverse((o) => {
          const mesh = o as import("three").Mesh;
          if (mesh.geometry) mesh.geometry.dispose();
          const mats = Array.isArray(mesh.material) ? mesh.material : mesh.material ? [mesh.material] : [];
          for (const m of mats) (m as import("three").Material).dispose();
        });
      };
    })().catch((err) => {
      console.warn("[space-bg] disabled:", err);
      host.style.display = "none";
    });

    return () => {
      disposed = true;
      cleanup?.();
    };
  }, []);

  return (
    <div
      aria-hidden="true"
      data-space-bg="on"
      className="pointer-events-none fixed inset-0 -z-10 overflow-hidden bg-[#010106]"
    >
      <div ref={hostRef} className="absolute inset-0" />
      {/* Legibility scrim. Page text ("Tasks board", subtitles, the 9-10px
          uppercase labels) otherwise sits straight on stars and solar panels and
          loses contrast. A flat layer guarantees a predictable surface for all
          content, and the radial adds extra depth where text is densest while
          easing off on the right so the astronaut stays the subject. */}
      <div className="absolute inset-0 bg-[#010106]/35" />
      <div className="absolute inset-0 bg-[radial-gradient(120%_100%_at_18%_35%,rgba(1,1,6,0.80)_0%,rgba(1,1,6,0.62)_45%,rgba(1,1,6,0.32)_72%,rgba(1,1,6,0.06)_100%)]" />
      <div className="absolute inset-x-0 top-0 h-32 bg-[linear-gradient(to_bottom,rgba(1,1,6,0.55),transparent)]" />
      <div className="absolute inset-x-0 bottom-0 h-40 bg-[linear-gradient(to_top,rgba(1,1,6,0.45),transparent)]" />
    </div>
  );
}
