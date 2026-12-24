// The form under Connection, which the AI page and the chat share: which service, with whose key,
// and which of its models (src/ai/connection.ts). It goes in for <!--shell:connection--> and
// <!--shell:connection-form-->.

export const CONNECTION_FORM = `<form class="disclosure__body ai__connection" id="connection-form" novalidate>
        <div class="form">
          <label class="form__label" for="service">Service:</label>
          <div class="form__control"><div class="select"><select id="service"></select></div></div>
          <label class="form__label" for="address">Address:</label>
          <div class="form__control">
            <input type="text" id="address" class="mono" inputmode="url" spellcheck="false" autocomplete="off" autocapitalize="off" aria-describedby="address-error">
            <p class="field__error" id="address-error" hidden></p>
          </div>
          <label class="form__label" for="key">API key:</label>
          <div class="form__control">
            <div class="ai__key">
              <input type="password" id="key" class="mono" spellcheck="false" autocomplete="off" aria-describedby="key-error key-hint">
              <button type="button" class="icon-button" id="show-key" data-tip-at="end"></button>
            </div>
            <p class="field__error" id="key-error" hidden></p>
            <p class="field__hint" id="key-hint"></p>
            <div class="check"><input type="checkbox" role="switch" class="switch" id="remember" aria-describedby="remember-hint"><label for="remember">Remember the key in this browser</label></div>
            <p class="field__hint" id="remember-hint">Other pages on bee-san.github.io could then read it. Use a key with a spending limit.</p>
          </div>
        </div>
        <div class="form">
          <label class="form__label" for="model">Model:</label>
          <div class="form__control">
            <input type="text" id="model" class="mono" list="models" spellcheck="false" autocomplete="off" autocapitalize="off" placeholder="Search models…" aria-describedby="model-error model-hint">
            <datalist id="models"></datalist>
            <p class="field__error" id="model-error" hidden></p>
            <p class="field__hint" id="model-hint">It has to be able to call tools.</p>
          </div>
          <label class="form__label" for="effort">Thinking:</label>
          <div class="form__control">
            <div class="select"><select id="effort" aria-describedby="effort-error effort-hint"><option value="default">Default</option><option value="low">Low</option><option value="medium">Medium</option><option value="high">High</option></select></div>
            <p class="field__error" id="effort-error" hidden></p>
            <p class="field__hint" id="effort-hint">How long a reasoning model thinks before it answers. Models that don’t reason refuse anything but Default.</p>
          </div>
          <label class="form__label" for="limit">Request limit:</label>
          <div class="form__control">
            <div class="input-suffix"><input type="number" id="limit" min="1" max="100" step="1" inputmode="numeric" aria-describedby="limit-error limit-hint"><span>requests</span></div>
            <p class="field__error" id="limit-error" hidden></p>
            <p class="field__hint" id="limit-hint">The AI is asked once or more per step. Each request is paid for, and is a little longer than the last.</p>
          </div>
          <span class="form__label"></span>
          <div class="form__control">
            <button type="submit" class="button" id="check" data-icon="link">Check Connection</button>
            <div role="status" id="checked"></div>
          </div>
        </div>
      </form>`;

/** The AI page's: the form in a section that opens. The chat has it in a dialog. */
export const CONNECTION = `<details class="disclosure" id="connection">
      <summary>Connection <span class="disclosure__summary" id="connection-summary">Not set up</span></summary>
      ${CONNECTION_FORM}
    </details>`;
