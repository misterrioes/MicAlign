/*
 * Frida hooks for every entry in Observation/functions.json (version 1),
 * plus native Android audio APIs (AAudio and OpenSL ES).
 *
 * Load with:
 * frida -U -f <package.name> -l microphone_hooks.js
 *
 * Entries without a descriptor cover every Java overload of that method.
 * Audio buffers and object contents are deliberately omitted from logs.
 *
 * Native API events use the same [microphone-hook] JSON prefix.
 * Native input is not proof of unsilenced physical microphone capture.
 * Callback invocation tracing is opt-in because it affects real-time threads.
 */

'use strict';

const TARGETS = [
  {
    id: 'media_recorder_start',
    className: 'android.media.MediaRecorder',
    methodName: 'start',
    argumentTypes: []
  },
  {
    id: 'media_recorder_set_audio_source',
    className: 'android.media.MediaRecorder',
    methodName: 'setAudioSource',
    argumentTypes: ['int']
  },
  {
    id: 'audio_record_start',
    className: 'android.media.AudioRecord',
    methodName: 'startRecording',
    argumentTypes: []
  },
  {
    id: 'audio_record_read_overloads',
    className: 'android.media.AudioRecord',
    methodName: 'read'
  },
  {
    id: 'audio_record_start_with_sync_event',
    className: 'android.media.AudioRecord',
    methodName: 'startRecording',
    argumentTypes: ['android.media.MediaSyncEvent']
  },
  {
    id: 'audio_record_builder_build',
    className: 'android.media.AudioRecord$Builder',
    methodName: 'build'
  },
  {
    id: 'speech_recognizer_create',
    className: 'android.speech.SpeechRecognizer',
    methodName: 'createSpeechRecognizer'
  },
  {
    id: 'speech_recognizer_start_listening',
    className: 'android.speech.SpeechRecognizer',
    methodName: 'startListening',
    argumentTypes: ['android.content.Intent']
  }
];

function log(event) {
  console.log('[microphone-hook] ' + JSON.stringify(event));
}

function safeArguments(args, types) {
  const result = [];

  for (let i = 0; i < args.length; i++) {
    const type = types[i];

    if (
      type === 'boolean' || type === 'byte' ||
      type === 'char' || type === 'short' ||
      type === 'int' || type === 'long' ||
      type === 'float' || type === 'double'
    ) {
      result.push(String(args[i]));
    } else {
      result.push(
        args[i] === null ? null : '<' + type + '>'
      );
    }
  }

  return result;
}

// ============================================================
// NATIVE INSTRUMENTATION
// ============================================================

const TRACE_NATIVE_DATA_CALLBACKS = false;

const AAUDIO_DIRECTION_OUTPUT = 0;
const AAUDIO_DIRECTION_INPUT = 1;
const AAUDIO_OK = 0;

const SL_RESULT_SUCCESS = 0;
const SL_RECORDSTATE_RECORDING = 3;

const nativeModules = new Map();

let nextNativeId = 0;

function nativeId(prefix) {
  return prefix + '-' + (++nextNativeId);
}

function key(pointer) {
  return pointer.toString();
}

function nativeEvent(id, signature, started, fields) {
  log(Object.assign({
    id: id,
    signature: signature,
    layer: 'native',
    timestamp: new Date(started).toISOString(),
    durationMs: Date.now() - started,
    outcome: 'returned'
  }, fields));
}

function hookError(id, error) {
  log({
    event: 'native_hook_error',
    id: id,
    error: String(error)
  });
}

function exportAddress(module, name) {
  if (typeof module.findExportByName === 'function') {
    return module.findExportByName(name);
  }

  // Compatibility with older Frida versions.
  return Module.findExportByName(module.name, name);
}

function moduleHooks(module) {
  const attached = new Map();

  return {
    attach(id, address, callbacks) {
      if (!address || address.isNull()) {
        log({
          event: 'native_install_failed',
          id: id,
          module: module.name,
          error: 'function unavailable'
        });

        return false;
      }

      const hookKey = id + ':' + key(address);

      if (attached.has(hookKey)) {
        return true;
      }

      try {
        const guarded = {};

        ['onEnter', 'onLeave'].forEach(function (phase) {
          if (callbacks[phase]) {
            guarded[phase] = function (value) {
              try {
                callbacks[phase].call(this, value);
              } catch (error) {
                this.hookFailed = true;
                hookError(id, error);
              }
            };
          }
        });

        attached.set(
          hookKey,
          Interceptor.attach(address, guarded)
        );

        log({
          event: 'native_installed',
          id: id,
          module: module.name
        });

        return true;

      } catch (error) {
        log({
          event: 'native_install_failed',
          id: id,
          module: module.name,
          error: String(error)
        });

        return false;
      }
    },

    exported(name, callbacks) {
      return this.attach(
        name,
        exportAddress(module, name),
        callbacks
      );
    },

    detach() {
      attached.forEach(function (listener) {
        try {
          listener.detach();
        } catch (_) {}
      });

      attached.clear();
    }
  };
}

function directionName(direction) {
  if (direction === AAUDIO_DIRECTION_INPUT) {
    return 'input';
  }

  if (direction === AAUDIO_DIRECTION_OUTPUT) {
    return 'output';
  }

  return 'unknown';
}

// ============================================================
// AAUDIO HOOKS
// libaaudio.so — Android API level 26+
// ============================================================

function installAAudio(module, hooks) {
  const builders = new Map();
  const streams = new Map();

  function getter(name) {
    const address = exportAddress(module, name);

    if (!address || address.isNull()) {
      return null;
    }

    return new NativeFunction(
      address,
      'int',
      ['pointer']
    );
  }

  const getDirection = getter(
    'AAudioStream_getDirection'
  );

  const getInputPreset = getter(
    'AAudioStream_getInputPreset'
  );

  function builderFor(pointer) {
    let builder = builders.get(key(pointer));

    if (!builder) {
      // A late attach might miss the earlier configuration.
      builder = {
        id: nativeId('aaudio-builder'),
        direction: null,
        inputPreset: null,
        callbackRegistered: false
      };

      builders.set(key(pointer), builder);
    }

    return builder;
  }

  function streamFor(pointer, builder) {
    if (pointer.isNull()) {
      return null;
    }

    let stream = streams.get(key(pointer));

    if (stream) {
      return stream;
    }

    stream = {
      id: nativeId('aaudio-stream'),
      direction: builder ? builder.direction : null,
      inputPreset: builder ? builder.inputPreset : null,
      callbackRegistered:
        builder ? builder.callbackRegistered : null,
      callbackObserved: false
    };

    // Query the actual configuration of the opened stream.
    try {
      if (getDirection) {
        stream.direction = getDirection(pointer);
      }

      if (
        stream.direction === AAUDIO_DIRECTION_INPUT &&
        getInputPreset
      ) {
        stream.inputPreset = getInputPreset(pointer);
      }

    } catch (error) {
      hookError('aaudio_stream_configuration', error);
    }

    streams.set(key(pointer), stream);

    return stream;
  }

  function inputFields(stream) {
    return {
      streamId: stream.id,
      direction: directionName(stream.direction),
      inputPreset: stream.inputPreset
    };
  }

  // Optional data callback monitoring.
  // Logs only the first callback per recording session.
  function traceDataCallback(address) {
    if (
      !TRACE_NATIVE_DATA_CALLBACKS ||
      address.isNull()
    ) {
      return;
    }

    hooks.attach('aaudio_data_callback', address, {
      onEnter(args) {
        const stream = streams.get(key(args[0]));

        if (
          !stream ||
          stream.direction !== AAUDIO_DIRECTION_INPUT ||
          stream.callbackObserved ||
          args[3].toInt32() <= 0
        ) {
          return;
        }

        stream.callbackObserved = true;

        // args[2] contains the audio buffer.
        // Never access or log its contents.

        log(Object.assign({
          id: 'aaudio_data_callback',
          signature: 'AAudioStream_dataCallback',
          layer: 'native',
          timestamp: new Date().toISOString(),
          outcome: 'invoked',
          evidence: 'input_data_callback',
          frames: args[3].toInt32()
        }, inputFields(stream)));
      }
    });
  }

  // ----------------------------------------------------------
  // AAudio_createStreamBuilder
  // ----------------------------------------------------------

  hooks.exported('AAudio_createStreamBuilder', {
    onEnter(args) {
      this.out = args[0];
    },

    onLeave(result) {
      if (
        this.hookFailed ||
        result.toInt32() !== AAUDIO_OK ||
        this.out.isNull()
      ) {
        return;
      }

      const pointer = this.out.readPointer();

      if (pointer.isNull()) {
        return;
      }

      builders.set(key(pointer), {
        id: nativeId('aaudio-builder'),
        direction: AAUDIO_DIRECTION_OUTPUT,
        inputPreset: null,
        callbackRegistered: false
      });
    }
  });

  // ----------------------------------------------------------
  // Audio direction and input preset configuration
  // ----------------------------------------------------------

  [
    [
      'AAudioStreamBuilder_setDirection',
      'direction'
    ],
    [
      'AAudioStreamBuilder_setInputPreset',
      'inputPreset'
    ]
  ].forEach(function (entry) {
    hooks.exported(entry[0], {
      onEnter(args) {
        this.started = Date.now();
        this.builder = builderFor(args[0]);
        this.value = args[1].toInt32();
      },

      onLeave() {
        if (this.hookFailed) {
          return;
        }

        this.builder[entry[1]] = this.value;

        nativeEvent(
          entry[0],
          entry[0],
          this.started,
          {
            builderId: this.builder.id,
            arguments: [String(this.value)],
            direction: directionName(
              this.builder.direction
            ),
            evidence: 'configuration'
          }
        );
      }
    });
  });

  // ----------------------------------------------------------
  // AAudio callback registration
  // ----------------------------------------------------------

  [
    'AAudioStreamBuilder_setDataCallback',
    'AAudioStreamBuilder_setPartialDataCallback'
  ].forEach(function (name) {
    // PartialDataCallback exists only on newer Android versions.
    if (!exportAddress(module, name)) {
      return;
    }

    hooks.exported(name, {
      onEnter(args) {
        this.started = Date.now();
        this.builder = builderFor(args[0]);
        this.callback = args[1];

        traceDataCallback(this.callback);
      },

      onLeave(result) {
        if (this.hookFailed) {
          return;
        }

        // Regular setter returns void; partial setter
        // returns an AAudio status code.
        const code =
          name === 'AAudioStreamBuilder_setPartialDataCallback'
            ? result.toInt32()
            : null;

        if (code === null || code === AAUDIO_OK) {
          this.builder.callbackRegistered =
            !this.callback.isNull();
        }

        nativeEvent(name, name, this.started, {
          builderId: this.builder.id,
          callbackRegistered:
            this.builder.callbackRegistered,
          direction: directionName(
            this.builder.direction
          ),
          result: code === null ? undefined : String(code),
          evidence: 'configuration'
        });
      }
    });
  });

  // ----------------------------------------------------------
  // AAudioStreamBuilder_openStream
  // ----------------------------------------------------------

  hooks.exported('AAudioStreamBuilder_openStream', {
    onEnter(args) {
      this.started = Date.now();
      this.builder = builderFor(args[0]);
      this.out = args[1];
    },

    onLeave(result) {
      if (this.hookFailed) {
        return;
      }

      const code = result.toInt32();
      let stream = null;

      if (
        code === AAUDIO_OK &&
        !this.out.isNull()
      ) {
        stream = streamFor(
          this.out.readPointer(),
          this.builder
        );
      }

      const direction =
        stream ? stream.direction : this.builder.direction;

      // Exclude known playback streams.
      if (direction === AAUDIO_DIRECTION_OUTPUT) {
        return;
      }

      nativeEvent(
        'aaudio_open_stream',
        'AAudioStreamBuilder_openStream',
        this.started,
        {
          builderId: this.builder.id,
          streamId: stream ? stream.id : null,
          direction: directionName(direction),
          inputPreset:
            stream
              ? stream.inputPreset
              : this.builder.inputPreset,
          callbackRegistered:
            stream
              ? stream.callbackRegistered
              : this.builder.callbackRegistered,
          result: String(code),
          evidence: 'initialization'
        }
      );
    }
  });

  // ----------------------------------------------------------
  // AAudioStreamBuilder_delete
  // ----------------------------------------------------------

  hooks.exported('AAudioStreamBuilder_delete', {
    onEnter(args) {
      this.builderKey = key(args[0]);
    },

    onLeave(result) {
      if (
        !this.hookFailed &&
        result.toInt32() === AAUDIO_OK
      ) {
        builders.delete(this.builderKey);
      }
    }
  });

  // ----------------------------------------------------------
  // Recording activation, stopping and closure
  // ----------------------------------------------------------

  [
    [
      'AAudioStream_requestStart',
      'aaudio_request_start',
      'activation_request'
    ],
    [
      'AAudioStream_requestStop',
      'aaudio_request_stop',
      'stop_request'
    ],
    [
      'AAudioStream_close',
      'aaudio_close_stream',
      'closure'
    ]
  ].forEach(function (target) {
    hooks.exported(target[0], {
      onEnter(args) {
        this.started = Date.now();
        this.streamKey = key(args[0]);
        this.stream = streamFor(args[0]);
      },

      onLeave(result) {
        if (this.hookFailed || !this.stream) {
          return;
        }

        const code = result.toInt32();

        if (
          this.stream.direction !== AAUDIO_DIRECTION_OUTPUT
        ) {
          nativeEvent(
            target[1],
            target[0],
            this.started,
            Object.assign({
              result: String(code),
              evidence: target[2]
            }, inputFields(this.stream))
          );
        }

        // AAudio start/stop requests are asynchronous.
        // Return value 0 means the request was accepted.

        if (
          target[0] === 'AAudioStream_requestStop' &&
          code === AAUDIO_OK
        ) {
          this.stream.callbackObserved = false;
        }

        if (
          target[0] === 'AAudioStream_close' &&
          code === AAUDIO_OK
        ) {
          streams.delete(this.streamKey);
        }
      }
    });
  });

  // ----------------------------------------------------------
  // AAudioStream_read
  // ----------------------------------------------------------

  hooks.exported('AAudioStream_read', {
    onEnter(args) {
      this.started = Date.now();
      this.stream = streamFor(args[0]);
      this.frames = args[2].toInt32();

      // args[1] points to the audio buffer.
      // Do not access or log it.
    },

    onLeave(result) {
      if (
        this.hookFailed ||
        !this.stream ||
        this.stream.direction === AAUDIO_DIRECTION_OUTPUT
      ) {
        return;
      }

      const framesRead = result.toInt32();

      nativeEvent(
        'aaudio_read',
        'AAudioStream_read',
        this.started,
        Object.assign({
          arguments: [String(this.frames)],
          result: String(framesRead),
          framesRead: framesRead,
          evidence:
            framesRead > 0 &&
            this.stream.direction === AAUDIO_DIRECTION_INPUT
              ? 'input_data_read'
              : 'read_attempt'
        }, inputFields(this.stream))
      );
    }
  });
}

// ============================================================
// OPENSL ES HOOKS
// libOpenSLES.so
//
// OpenSL ES uses interface function pointers rather than
// directly exported functions for most operations.
// ============================================================

function installOpenSLES(module, hooks) {
  const objects = new Map();
  const engines = new Map();
  const records = new Map();
  const queues = new Map();

  function slot(itf, index) {
    return itf
      .readPointer()
      .add(index * Process.pointerSize)
      .readPointer();
  }

  function readIid(name) {
    const address = exportAddress(module, name);

    if (!address || address.isNull()) {
      log({
        event: 'native_install_failed',
        id: name,
        module: module.name,
        error: 'interface ID unavailable'
      });

      return null;
    }

    return address.readPointer();
  }

  const engineIid = readIid('SL_IID_ENGINE');

  const recordIid = readIid('SL_IID_RECORD');

  const queueIid = readIid(
    'SL_IID_ANDROIDSIMPLEBUFFERQUEUE'
  );

  function sameIid(candidate, expected) {
    if (
      !expected ||
      expected.isNull() ||
      candidate.isNull()
    ) {
      return false;
    }

    if (candidate.equals(expected)) {
      return true;
    }

    // SLInterfaceID represents a 16-byte UUID.
    const a = new Uint8Array(
      candidate.readByteArray(16)
    );

    const b = new Uint8Array(
      expected.readByteArray(16)
    );

    for (let i = 0; i < 16; i++) {
      if (a[i] !== b[i]) {
        return false;
      }
    }

    return true;
  }

  function cleanupObject(owner) {
    objects.delete(owner.objectKey);

    [engines, records, queues].forEach(function (map) {
      map.forEach(function (value, interfaceKey) {
        if (value === owner) {
          map.delete(interfaceKey);
        }
      });
    });
  }

  function trackObject(object, type, source) {
    if (object.isNull()) {
      return;
    }

    const owner = {
      id: nativeId(
        type === 'engine'
          ? 'opensles-engine'
          : 'opensles-recorder'
      ),
      objectKey: key(object),
      type: type,
      source: source,
      callbackObserved: false
    };

    objects.set(owner.objectKey, owner);

    // --------------------------------------------------------
    // SLObjectItf::GetInterface — vtable slot 3
    // --------------------------------------------------------

    hooks.attach(
      'opensles_get_interface',
      slot(object, 3),
      {
        onEnter(args) {
          this.owner = objects.get(key(args[0]));

          if (!this.owner) {
            return;
          }

          const iid = args[1];

          this.kind = null;

          if (
            this.owner.type === 'engine' &&
            sameIid(iid, engineIid)
          ) {
            this.kind = 'engine';
          }

          if (
            this.owner.type === 'recorder' &&
            sameIid(iid, recordIid)
          ) {
            this.kind = 'record';
          }

          if (
            this.owner.type === 'recorder' &&
            sameIid(iid, queueIid)
          ) {
            this.kind = 'queue';
          }

          this.out = args[2];
        },

        onLeave(result) {
          if (
            this.hookFailed ||
            !this.kind ||
            result.toInt32() !== SL_RESULT_SUCCESS ||
            this.out.isNull()
          ) {
            return;
          }

          const itf = this.out.readPointer();

          if (itf.isNull()) {
            return;
          }

          if (this.kind === 'engine') {
            trackEngine(itf, this.owner);
          }

          if (this.kind === 'record') {
            trackRecord(itf, this.owner);
          }

          if (this.kind === 'queue') {
            trackQueue(itf, this.owner);
          }
        }
      }
    );

    // --------------------------------------------------------
    // SLObjectItf::Destroy — vtable slot 6
    // --------------------------------------------------------

    hooks.attach(
      'opensles_destroy',
      slot(object, 6),
      {
        onEnter(args) {
          this.started = Date.now();
          this.owner = objects.get(key(args[0]));
        },

        onLeave() {
          if (this.hookFailed || !this.owner) {
            return;
          }

          if (this.owner.type === 'recorder') {
            nativeEvent(
              'opensles_destroy',
              'SLObjectItf.Destroy',
              this.started,
              {
                recorderId: this.owner.id,
                source: this.owner.source,
                evidence: 'closure'
              }
            );
          }

          cleanupObject(this.owner);
        }
      }
    );

    return owner;
  }

  // ----------------------------------------------------------
  // Determine the audio source type.
  // ----------------------------------------------------------

  function sourceType(source) {
    if (source.isNull()) {
      return 'unknown';
    }

    try {
      // SLDataSource.pLocator points to a source locator.
      const locator = source.readPointer();

      if (locator.isNull()) {
        return 'unknown';
      }

      const locatorType = locator.readU32();

      // SL_DATALOCATOR_IODEVICE = 3
      // SL_IODEVICE_AUDIOINPUT = 1

      if (locatorType !== 3) {
        return 'other';
      }

      return locator.add(4).readU32() === 1
        ? 'audio_input_device'
        : 'other';

    } catch (_) {
      return 'unknown';
    }
  }

  // ----------------------------------------------------------
  // SLEngineItf::CreateAudioRecorder — vtable slot 3
  // ----------------------------------------------------------

  function trackEngine(itf, owner) {
    engines.set(key(itf), owner);

    hooks.attach(
      'opensles_create_audio_recorder',
      slot(itf, 3),
      {
        onEnter(args) {
          this.engine = engines.get(key(args[0]));

          if (!this.engine) {
            return;
          }

          this.started = Date.now();
          this.out = args[1];
          this.source = sourceType(args[2]);
        },

        onLeave(result) {
          if (this.hookFailed || !this.engine) {
            return;
          }

          const code = result.toInt32();

          let recorder = null;

          if (
            code === SL_RESULT_SUCCESS &&
            !this.out.isNull()
          ) {
            recorder = trackObject(
              this.out.readPointer(),
              'recorder',
              this.source
            );
          }

          nativeEvent(
            'opensles_create_audio_recorder',
            'SLEngineItf.CreateAudioRecorder',
            this.started,
            {
              engineId: this.engine.id,
              recorderId: recorder ? recorder.id : null,
              source: this.source,
              result: String(code),
              evidence: 'initialization'
            }
          );
        }
      }
    );
  }

  // ----------------------------------------------------------
  // SLRecordItf::SetRecordState — vtable slot 0
  //
  // STOPPED   = 1
  // PAUSED    = 2
  // RECORDING = 3
  // ----------------------------------------------------------

  function trackRecord(itf, owner) {
    records.set(key(itf), owner);

    hooks.attach(
      'opensles_set_record_state',
      slot(itf, 0),
      {
        onEnter(args) {
          this.owner = records.get(key(args[0]));

          if (!this.owner) {
            return;
          }

          this.started = Date.now();
          this.state = args[1].toUInt32();

          if (this.state === SL_RECORDSTATE_RECORDING) {
            this.owner.callbackObserved = false;
          }
        },

        onLeave(result) {
          if (this.hookFailed || !this.owner) {
            return;
          }

          const code = result.toInt32();
          const state = this.state;

          nativeEvent(
            'opensles_set_record_state',
            'SLRecordItf.SetRecordState',
            this.started,
            {
              recorderId: this.owner.id,
              source: this.owner.source,
              arguments: [String(state)],
              recordState: ({
                1: 'stopped',
                2: 'paused',
                3: 'recording'
              })[state] || 'unknown',
              result: String(code),
              evidence:
                state === SL_RECORDSTATE_RECORDING
                  ? 'activation_request'
                  : 'state_change'
            }
          );
        }
      }
    );
  }

  // ----------------------------------------------------------
  // SLAndroidSimpleBufferQueueItf::RegisterCallback
  // vtable slot 3
  // ----------------------------------------------------------

  function trackQueue(itf, owner) {
    queues.set(key(itf), owner);

    hooks.attach(
      'opensles_register_buffer_callback',
      slot(itf, 3),
      {
        onEnter(args) {
          this.owner = queues.get(key(args[0]));

          if (!this.owner) {
            return;
          }

          this.started = Date.now();
          this.callback = args[1];

          if (
            !TRACE_NATIVE_DATA_CALLBACKS ||
            this.callback.isNull()
          ) {
            return;
          }

          hooks.attach(
            'opensles_buffer_callback',
            this.callback,
            {
              onEnter(callbackArgs) {
                const recorder = queues.get(
                  key(callbackArgs[0])
                );

                if (
                  !recorder ||
                  recorder.callbackObserved
                ) {
                  return;
                }

                recorder.callbackObserved = true;

                // Do not access the buffer queue or user data.

                log({
                  id: 'opensles_buffer_callback',
                  signature:
                    'slAndroidSimpleBufferQueueCallback',
                  layer: 'native',
                  timestamp: new Date().toISOString(),
                  outcome: 'invoked',
                  recorderId: recorder.id,
                  source: recorder.source,
                  evidence: 'recorder_buffer_callback'
                });
              }
            }
          );
        },

        onLeave(result) {
          if (this.hookFailed || !this.owner) {
            return;
          }

          nativeEvent(
            'opensles_register_buffer_callback',
            'SLAndroidSimpleBufferQueueItf.RegisterCallback',
            this.started,
            {
              recorderId: this.owner.id,
              source: this.owner.source,
              callbackRegistered: !this.callback.isNull(),
              result: String(result.toInt32()),
              evidence: 'configuration'
            }
          );
        }
      }
    );
  }

  // ----------------------------------------------------------
  // slCreateEngine — exported OpenSL ES entry point
  // ----------------------------------------------------------

  hooks.exported('slCreateEngine', {
    onEnter(args) {
      this.started = Date.now();
      this.out = args[0];
    },

    onLeave(result) {
      if (this.hookFailed) {
        return;
      }

      const code = result.toInt32();

      let engine = null;

      if (
        code === SL_RESULT_SUCCESS &&
        !this.out.isNull()
      ) {
        engine = trackObject(
          this.out.readPointer(),
          'engine',
          null
        );
      }

      nativeEvent(
        'opensles_create_engine',
        'slCreateEngine',
        this.started,
        {
          engineId: engine ? engine.id : null,
          result: String(code),

          // Engine initialization can also be used for playback.
          evidence: 'engine_initialization'
        }
      );
    }
  });
}

// ============================================================
// NATIVE MODULE DISCOVERY
//
// Handles libraries loaded before or during application execution.
// ============================================================

function installNativeModule(module) {
  if (
    module.name !== 'libaaudio.so' &&
    module.name !== 'libOpenSLES.so'
  ) {
    return;
  }

  const moduleKey = key(module.base);

  if (nativeModules.has(moduleKey)) {
    return;
  }

  const hooks = moduleHooks(module);

  nativeModules.set(moduleKey, hooks);

  try {
    if (module.name === 'libaaudio.so') {
      installAAudio(module, hooks);
    } else {
      installOpenSLES(module, hooks);
    }

    log({
      event: 'native_module_ready',
      module: module.name
    });

  } catch (error) {
    log({
      event: 'native_install_failed',
      module: module.name,
      error: String(error)
    });
  }
}

let nativeModuleObserver = null;

if (typeof Process.attachModuleObserver === 'function') {
  nativeModuleObserver = Process.attachModuleObserver({
    onAdded: installNativeModule,

    onRemoved(module) {
      const moduleKey = key(module.base);

      const hooks = nativeModules.get(moduleKey);

      if (hooks) {
        hooks.detach();
        nativeModules.delete(moduleKey);
      }
    }
  });

} else {
  // Fallback for older versions of Frida.
  // Polling may miss calls made immediately after library loading.

  log({
    event: 'native_warning',
    message:
      'Module observer unavailable; polling may miss early native calls. Upgrade Frida.'
  });

  function scanNativeModules() {
    Process.enumerateModules().forEach(
      installNativeModule
    );
  }

  scanNativeModules();

  setInterval(scanNativeModules, 250);
}

log({
  event: 'native_monitor_ready',
  callbackTracing: TRACE_NATIVE_DATA_CALLBACKS
});

// ============================================================
// ORIGINAL JAVA HOOKS
// ============================================================

Java.perform(function () {
  let installed = 0;

  TARGETS.forEach(function (target) {
    try {
      const klass = Java.use(target.className);
      const method = klass[target.methodName];

      if (!method) {
        throw new Error('method unavailable');
      }

      const overloads =
        target.argumentTypes === undefined
          ? method.overloads
          : [
              method.overload.apply(
                method,
                target.argumentTypes
              )
            ];

      overloads.forEach(function (overload) {
        const types = overload.argumentTypes.map(
          function (type) {
            return type.className;
          }
        );

        const returnType =
          overload.returnType.className;

        const signature =
          target.className + '.' +
          target.methodName +
          '(' + types.join(', ') + '): ' +
          returnType;

        overload.implementation = function () {
          const started = Date.now();

          const event = {
            id: target.id,
            signature: signature,
            timestamp: new Date(started).toISOString(),
            arguments: safeArguments(arguments, types)
          };

          try {
            const result = overload.apply(
              this,
              arguments
            );

            event.outcome = 'returned';
            event.durationMs = Date.now() - started;

            // AudioRecord.read returns the number of
            // samples/bytes read or an error code.

            if (
              target.id === 'audio_record_read_overloads'
            ) {
              event.result = String(result);
            }

            log(event);

            return result;

          } catch (error) {
            event.outcome = 'threw';
            event.durationMs = Date.now() - started;
            event.error = String(error);

            log(event);

            throw error;
          }
        };

        installed++;

        log({
          event: 'installed',
          id: target.id,
          signature: signature
        });
      });

    } catch (error) {
      log({
        event: 'install_failed',
        id: target.id,
        error: String(error)
      });
    }
  });

  log({
    event: 'ready',
    installedOverloads: installed,
    targetEntries: TARGETS.length
  });
});